"""Junta o que a pessoa explicou durante uma investigação e tira daí as conclusões do relatório.

Tudo fica na memória até a pessoa salvar. Não usa a internet: aproveita só as consultas já feitas.
O texto do relatório é montado em relatorio_arquivo.py.
"""

import dataclasses
import datetime
import re

import certeza
import curiosidades
import dois_scans
import dominio
import falhas
import leitor_smb
import tipo_maquina
import trilha
from comum import FERRAMENTAS, carregar
from nmap import DISTRO, achar_versoes

REFERENCIAS = carregar("referencias.json")
SEM_ALVO = "Alvo não informado"
CRITICA, ALTA, MEDIA, BAIXA, INFORMATIVA = range(5)
VISTO = "Observado no resultado. Não foi explorado."
POSSIVEL = "Deduzido do que o servidor mostrou. Não foi confirmado nem explorado."
NAO_CONSULTADO = "As falhas desta versão não foram consultadas."
LEVES = re.compile(r"^(Proteção dos cookies|DMARC|SPF: falta)")
SEM_SENHA = re.compile(
    r"sem senha|sem pedir senha|sem login|sem controle|exposta|usuário anonymous|\(VNC\)|Heartbleed", re.I
)
GRAUS = {
    "alta": (ALTA, "Dá acesso ou mostra dados sem controle."),
    "media": (MEDIA, "Enfraquece a proteção do serviço."),
    "baixa": (BAIXA, "Enfraquece uma proteção, com impacto limitado."),
}
MAX_PROVA = 3  # linhas do resultado mostradas em cada achado
MAX_LINHA = 200


@dataclasses.dataclass(eq=False)  # dois itens iguais ainda são dois itens
class Item:
    """Uma explicação guardada. r é a resposta de motor.explicar.

    Na ficha de um domínio e na comparação de dois scans, r é None.
    """

    hora: datetime.datetime
    titulo: str
    detalhe: str
    texto: str
    r: dict | None = None
    extras: list = dataclasses.field(default_factory=list)  # a mesma lista do balão, que ainda pode crescer
    dominio: str = ""
    ficha: dict | None = None
    escondeu: bool = False
    nota: str = ""
    comparacao: dois_scans.Comparacao | None = None  # vem com uma ficha vazia

    @property
    def comando(self):
        """O comando que gerou o resultado, se a pessoa o selecionou."""
        if self.comparacao:
            return f"comparação de {self.comparacao.antes.arquivo} com {self.comparacao.depois.arquivo}"
        if self.ficha is not None:
            return f"ficha de {self.dominio}, no Reconta"
        if "texto_curto" in self.r:
            return f"código de {self.r['alvo'] or self.r['blocos'][0]['titulo']}"
        comandos = [
            b["titulo"]
            for b in self.r["blocos"]
            if b["tipo"] == "secao" and not b["titulo"].startswith("Resultado de")
        ]
        return "; ".join(comandos) or f"resultado de {self.r['ferramenta']} (comando não selecionado)"


@dataclasses.dataclass
class Achado:
    """Um ponto do relatório. nivel é a severidade sugerida; prova são linhas do resultado."""

    nivel: int
    titulo: str
    descricao: str
    risco: str
    recomendacao: str
    certeza: certeza.Certeza
    maquina: str
    item: Item
    prova: list
    porta: str = ""
    codigos: list = dataclasses.field(default_factory=list)  # CWE e WSTG
    decisao: str = ""  # o que a pessoa marcou: certeza.MARCOU, certeza.DESCARTOU ou nada

    @property
    def situacao(self):
        """A certeza em uma frase, para o relatório."""
        if self.certeza.nivel == certeza.CONFIRMADO:
            return "Conferido por quem fez a investigação." if self.decisao else VISTO
        return POSSIVEL if self.certeza.nivel != certeza.A_CONSULTAR else NAO_CONSULTADO


def maquina_do_alvo(alvo):
    """Só o endereço: https://site.com:8080/a vira site.com."""
    return re.sub(r"^(?:\w+:)?//", "", alvo or "").split("/")[0].split(":")[0] or SEM_ALVO


def _par(comparacao):
    """O que identifica os dois arquivos de uma comparação."""
    return [(s.arquivo, s.data, s.comando) for s in (comparacao.antes, comparacao.depois)]


class Investigacao:
    """Nome, alvo, autorização e os itens, na ordem em que entraram."""

    def __init__(self, nome, alvo="", autorizacao="", responsavel=""):
        self.nome = nome.strip() or f"Investigação de {datetime.date.today():%d/%m/%Y}"
        self.alvo, self.autorizacao = alvo.strip(), autorizacao.strip()
        self.responsavel, self.versao = responsavel.strip(), 1  # a versão sobe a cada arquivo salvo
        self.inicio = datetime.datetime.now()
        self.itens = []
        self.marcados = set()  # (endereço, chave de progresso.py) que a pessoa marcou à mão. Só na memória
        self.decisoes = {}  # {(máquina, título do achado): certeza.MARCOU ou certeza.DESCARTOU}
        self.anterior = None  # relatório que está sendo conferido de novo, de reteste.py
        self.salvo = True  # ainda não há nada a perder

    def mudou(self):
        """Marca que há algo que ainda não foi para o arquivo."""
        self.salvo = False

    def _guardar(self, item):
        self.itens.append(item)
        self.mudou()
        return item

    def acrescentar(self, texto, r, extras, escondeu=False):
        """Guarda um resultado e devolve o item. Comando ainda sem resultado, dúvida e repetido não entram.

        Se o mesmo texto já estiver guardado, devolve o item antigo.
        """
        if not (r["resultado"] and r["nivel"]):
            return None
        texto = r.get("texto_curto") or texto  # de uma página, só o que foi achado
        for item in self.itens:
            if item.texto == texto:
                item.r, item.extras = r, extras
                return item
        portas = maquinas_do_resultado(r)
        if len(portas) == 1:
            titulo = f"Portas de {next(iter(portas))}"
        elif portas:
            titulo = f"Portas de {len(portas)} máquinas"
        else:
            nome = "Código da página" if "texto_curto" in r else r["ferramenta"]
            titulo = f"{nome}: {r['dominio'] or r['alvo'] or 'resultado'}"
        agora = datetime.datetime.now()
        return self._guardar(Item(agora, titulo, r["resumo"], texto, r, extras, escondeu=escondeu))

    def acrescentar_ficha(self, nome, ficha):
        """Guarda a ficha de um domínio, ou atualiza a que já existe."""
        for item in self.itens:
            if item.dominio == nome:
                if item.ficha != ficha:
                    item.ficha, item.texto = dict(ficha), dominio.ficha(nome, ficha)
                    self.mudou()
                return item
        texto = dominio.ficha(nome, ficha)
        agora = datetime.datetime.now()
        return self._guardar(
            Item(
                agora, f"Domínio {nome}", "Ficha com fontes públicas", texto, dominio=nome, ficha=dict(ficha)
            )
        )

    def acrescentar_comparacao(self, comparacao):
        """Guarda a comparação de dois scans e devolve o item, ou None se ela já está guardada igual.

        O mesmo par de arquivos com outro resultado troca a comparação antiga, sem perder a nota.
        """
        texto, detalhe = dois_scans.resumo(comparacao), dois_scans.titulo(comparacao)
        for item in self.itens:
            if item.comparacao and _par(item.comparacao) == _par(comparacao):
                if item.texto == texto:
                    return None
                item.comparacao, item.texto, item.detalhe = comparacao, texto, detalhe
                self.mudou()
                return item
        agora = datetime.datetime.now()
        return self._guardar(
            Item(agora, "Comparação de dois scans", detalhe, texto, ficha={}, comparacao=comparacao)
        )

    def decidir(self, achado, decisao):
        """Guarda se a pessoa confirmou ou descartou um achado. Vazio desfaz."""
        chave = (achado.maquina, achado.titulo)
        if decisao:
            self.decisoes[chave] = decisao
        else:
            self.decisoes.pop(chave, None)
        self.mudou()

    def tirar(self, item):
        """Remove um item."""
        self.itens.remove(item)
        self.mudou()

    def anotar(self, item, nota):
        """Troca a nota de um item."""
        if nota.strip() != item.nota:
            item.nota = nota.strip()
            self.mudou()


# ---- Conclusões ----


def endereco_do_titulo(titulo):
    """O IP em "Resultado de nome (IP)", para a mesma máquina não aparecer com dois nomes."""
    nome, _, ip = titulo.removeprefix("Resultado de ").partition(" (")
    return ip.split(")")[0] or nome.split(" ")[0]


def por_maquina(r):
    """Gera (máquina, bloco) para cada bloco do resultado."""
    maquina = maquina_do_alvo(r["dominio"] or r["alvo"])
    for b in r["blocos"]:
        if b["tipo"] == "secao":
            if b["titulo"].startswith("Resultado de "):
                maquina = endereco_do_titulo(b["titulo"])
            elif b.get("alvo"):  # um comando: o que vem depois é da máquina dele
                maquina = maquina_do_alvo(b["alvo"])
        else:
            yield maquina, b


def maquinas_do_resultado(r):
    """{máquina: {porta: (estado, programa)}} de um resultado."""
    maquinas = {}
    for maquina, b in por_maquina(r):
        if b["tipo"] == "porta" and "/" in b["titulo"]:
            porta = b["titulo"].split()[0]
            maquinas.setdefault(maquina, {})[porta] = (b["estado"], b.get("servico") or "")
    return maquinas


def maquinas(inv):
    """As portas de todas as máquinas. O resultado mais novo vale mais, sem perder a versão já descoberta."""
    todas = {}
    for item in inv.itens:
        for maquina, portas in maquinas_do_resultado(item.r).items() if item.r else ():
            juntas = todas.setdefault(maquina, {})
            for porta, (estado, programa) in portas.items():
                antes = juntas.get(porta, ("", ""))
                if antes[0] == estado and achar_versoes(antes[1]) and not achar_versoes(programa):
                    programa = antes[1]
                juntas[porta] = (estado, programa)
    return {m: dict(sorted(p.items(), key=lambda x: int(x[0].split("/")[0]))) for m, p in todas.items()}


def _linhas(texto, *trechos):
    """As primeiras linhas do resultado que têm um dos trechos."""
    achadas = [linha.strip() for linha in texto.split("\n") if any(t and t in linha for t in trechos)]
    return [x[:MAX_LINHA] + ("…" if len(x) > MAX_LINHA else "") for x in achadas[:MAX_PROVA]]


def _juntar_abas(blocos):
    """Junta em um achado só as proteções que faltam, para o relatório não parecer mais grave do que é."""
    faltam = None
    for maquina, b in blocos:
        if b.get("aba") != "Faltam":
            yield maquina, b
            continue
        partes = b["texto"].split("\nComo corrigir: ")
        if not faltam:
            titulo = "Proteções do navegador ausentes"
            faltam = maquina, {**b, "titulo": titulo, "nomes": [], "correcoes": []}
        faltam[1]["nomes"].append(f"{b['titulo']}: {partes[0]}")
        faltam[1]["correcoes"].append(partes[1])
    if faltam:
        maquina, b = faltam
        corrigir = "\n".join(f"Como corrigir: {c}" for c in b["correcoes"])
        yield maquina, {**b, "texto": "\n".join(b["nomes"]) + "\n" + corrigir}


def _separar(texto):
    """(descrição, risco, recomendação) de uma explicação pronta."""
    partes = {"": [], "Atenção: ": [], "Como corrigir: ": []}
    for linha in texto.split("\n"):
        if linha and not linha.startswith("Resposta: "):
            comeco = next((c for c in partes if c and linha.startswith(c)), "")
            resto = linha.removeprefix(comeco)
            partes[comeco].append(resto[:1].upper() + resto[1:])
    return tuple("\n".join(x) for x in partes.values())


def _dos_alertas(item):
    """Alertas dos scripts do nmap e qualquer outra explicação do alvo que traga como corrigir."""
    for maquina, b in _juntar_abas(por_maquina(item.r)):
        if b["tipo"] != "alerta" and "Como corrigir:" not in b["texto"]:
            continue
        corpo = b["texto"].split("\n")
        resposta = next((x.removeprefix("Resposta: ") for x in corpo if x.startswith("Resposta: ")), "")
        titulo = re.sub(r" \(porta \d+\)$", "", b["titulo"])
        if b["tipo"] == "script":
            nivel, risco = INFORMATIVA, "Pode ser normal neste servidor. Vale conferir."
        elif b.get("grau"):
            nivel, risco = GRAUS[b["grau"]]
        elif SEM_SENHA.search(titulo + " " + corpo[0]):
            nivel, risco = ALTA, "Dá acesso ou mostra dados sem controle."
        elif LEVES.search(titulo):
            nivel, risco = BAIXA, "Enfraquece uma proteção, com impacto limitado."
        else:
            nivel, risco = MEDIA, "Enfraquece a proteção do serviço."
        citados = resposta.rstrip("…") if resposta else corpo[0].split(":")[0]
        prova = b.get("prova") or _linhas(item.texto, *re.split(r"[;,] ", citados))
        prova = prova or ([resposta] if resposta else [])
        texto = "\n".join(x for x in b["texto"].split("\n") if x not in b.get("prova", ()))
        descricao, atencao, recomendacao = _separar(texto)
        yield Achado(
            nivel,
            titulo,
            descricao,
            atencao or risco,
            recomendacao or "Confirme se este serviço precisa ficar assim.",
            certeza.do_alerta(titulo, prova),
            maquina,
            item,
            prova,
            b.get("porta") or "",
            _codigos(titulo, resposta),
        )


def _codigos(titulo, resposta=""):
    """Referências CWE e WSTG do achado. Vem vazio quando nenhuma serve bem."""
    achados = [
        c
        for regra in REFERENCIAS["regras"]
        if re.search(regra["padrao"], titulo) or (resposta and re.search(regra["padrao"], resposta))
        for c in regra["codigos"]
    ]
    return list(dict.fromkeys(achados))


def _versoes(item):
    """Gera (máquina, porta, versão) para cada programa do resultado."""
    achadas = [
        (maquina, b["titulo"].split()[0], v)
        for maquina, b in por_maquina(item.r)
        if b["tipo"] == "porta"
        for v in achar_versoes(b.get("servico") or "")
    ]
    com_dono = {(v["nome"], v["versao"]) for _, _, v in achadas}
    donos = {  # com vários comandos na seleção, cada versão é da máquina do comando dela
        (v["nome"], v["versao"]): maquina_do_alvo(alvo)
        for _, alvo, linhas in item.r["secoes"]
        if alvo
        for v in achar_versoes("\n".join(linhas))
    }
    sozinha = maquina_do_alvo(item.r["dominio"] or item.r["alvo"])
    soltas = [v for v in item.r["versoes"] if (v["nome"], v["versao"]) not in com_dono]
    return achadas + [(donos.get((v["nome"], v["versao"]), sozinha), "", v) for v in soltas]


def _linhas_da_maquina(item, maquina):
    """As linhas do resultado que são desta máquina, ou todas, se não der para separar."""
    minhas = []
    for _, alvo, linhas in item.r["secoes"]:
        dona = maquina_do_alvo(item.r["dominio"] or alvo or item.r["alvo"])
        for linha in linhas:
            if linha.startswith("Nmap scan report for "):
                dona = endereco_do_titulo(linha.removeprefix("Nmap scan report for "))
            if dona == maquina:
                minhas.append(linha)
    return minhas or item.texto.split("\n")


def _sistemas(inv):
    """{máquina: linhas que citam a distribuição}. O que um serviço conta vale para os outros da máquina."""
    achadas = {}
    for item in inv.itens:
        for maquina in {m for m, *_ in _versoes(item)} if item.r else ():
            dela = [x for x in _linhas_da_maquina(item, maquina) if DISTRO.search(x)]
            achadas.setdefault(maquina, []).extend(dela)
    return achadas


def _versoes_atuais(inv, item, portas):
    """As versões de um item, menos a que um resultado mais novo já mostrou diferente na mesma porta."""
    for maquina, porta, v in _versoes(item):
        _, programa = portas.get(maquina, {}).get(porta, ("", ""))
        agora = {x["versao"] for x in achar_versoes(programa) if x["nome"] == v["nome"]}
        if not agora or v["versao"] in agora:
            yield maquina, porta, v


def sem_consulta(inv):
    """[versão] dos programas cujas falhas conhecidas ninguém consultou, sem repetir."""
    achadas, portas = {}, maquinas(inv)
    for item in inv.itens:
        for _, _, v in _versoes_atuais(inv, item, portas) if item.r else ():
            if falhas.ja_consultadas(v["cpe"], v["versao"]) is None:
                achadas[v["cpe"], v["versao"]] = v
    return list(achadas.values())


def _das_versoes(inv, item, portas, sistemas):
    for maquina, porta, v in _versoes_atuais(inv, item, portas):
        nome, sistema = f"{v['nome']} {v['versao']}", sistemas.get(maquina, [])
        v = {**v, "distro": v["distro"] or bool(sistema)}
        dela = _linhas_da_maquina(item, maquina)
        do_servico = [x for x in dela if porta and x.startswith(porta)]
        prova = _linhas("\n".join(do_servico), v["versao"]) or _linhas("\n".join(dela), v["versao"])
        proprias = [x for x in prova if DISTRO.search(x)]
        ressalva = (
            " A distribuição do sistema pode já ter corrigido sem mudar a versão." if v["distro"] else ""
        )
        lista = falhas.ja_consultadas(v["cpe"], v["versao"])
        onde = (certeza.da_versao(v, proprias or sistema), maquina, item, prova, porta)
        if (fim := curiosidades.suporte_ja_consultado(v)) and "não recebe mais correções" in fim:
            titulo = f"{nome} sem suporte"
            yield Achado(
                MEDIA,
                titulo,
                fim,
                "Falhas novas não serão corrigidas nesta versão." + ressalva,
                "Atualize para uma versão que ainda recebe correções.",
                *onde,
                _codigos(titulo),
            )
        if lista is None:
            yield Achado(
                INFORMATIVA,
                f"{nome}: falhas não consultadas",
                "As falhas conhecidas desta versão não foram consultadas durante a investigação.",
                "Falta conferir. Não quer dizer que seja seguro.",
                f"Consulte as falhas conhecidas do {nome}.",
                certeza.da_versao(v, prova, consultada=False),
                *onde[1:],
            )
        elif lista:
            yield _das_falhas(nome, lista, ressalva, onde)


def _das_falhas(nome, lista, ressalva, onde):
    """Um só achado com as falhas mais urgentes de um programa."""
    gravidades = {f["gravidade"] for f in lista}
    if any(f["ataques"] for f in lista):
        nivel, risco = CRITICA, "Há falha desta versão usada em ataques reais."
    elif gravidades & {"crítica", "alta"}:
        nivel, risco = ALTA, "Há falhas graves para esta versão."
    elif "média" in gravidades:
        nivel, risco = MEDIA, "Há falhas de gravidade média para esta versão."
    else:
        nivel, risco = BAIXA, "As falhas desta versão têm gravidade baixa ou sem nota."
    linhas = [f"{len(lista)} falhas possíveis no NVD." if len(lista) > 1 else "1 falha possível no NVD."]
    for f in lista[:MAX_PROVA]:
        chance = f", chance de exploração em 30 dias: {f['epss'] * 100:.0f}%" if f["epss"] else ""
        uso = ", já usada em ataques reais" if f["ataques"] else ""
        linhas.append(f"{f['id']}: gravidade {f['gravidade']}{chance}{uso}. {f['resumo'] or ''}".strip())
    correcao = next((f["correcao"] for f in lista if f["correcao"]), None)
    recomendacao = f"Atualize o {nome} para a {correcao}." if correcao else f"Atualize o {nome}."
    titulo = f"{nome} com falhas conhecidas"
    return Achado(nivel, titulo, "\n".join(linhas), risco + ressalva, recomendacao, *onde, _codigos(titulo))


def _da_ficha(item):
    dns = item.ficha.get("dns")
    if not isinstance(dns, dict) or not dns["existe"]:
        return
    for sigla, (titulo, texto, classe) in dominio.protecao(dns).items():
        if classe == "aviso":
            prova = [f"{sigla.upper()} no DNS: {dns[sigla] or 'nenhum registro'}"]
            descricao, _, recomendacao = _separar(texto)
            risco = "Facilita o e-mail falso com o nome do domínio."
            nivel = BAIXA if LEVES.search(titulo) else MEDIA
            titulo = re.sub(r"^(\w+): falta$", r"Domínio sem \1", titulo)
            yield Achado(
                nivel,
                titulo,
                descricao,
                risco,
                recomendacao,
                certeza.do_alerta(titulo, prova),
                item.dominio,
                item,
                prova,
            )


def positivos(inv):
    """Frases sobre o que está bem, só com o que foi conferido."""
    frases = []
    for item in inv.itens:
        if item.r is None:
            dns, registro = item.ficha.get("dns"), item.ficha.get("registro")
            if isinstance(dns, dict) and dns["existe"]:
                bons = [s.upper() for s, (_, _, c) in dominio.protecao(dns).items() if c == "ok"]
                frases += [f"{item.dominio} publica {sigla}." for sigla in bons]
            if isinstance(registro, dict) and registro.get("dnssec"):
                frases.append(f"{item.dominio} usa DNSSEC.")
            continue
        for _, _, v in _versoes(item):
            if falhas.ja_consultadas(v["cpe"], v["versao"]) == []:
                frases.append(f"O NVD não lista falhas para {v['nome']} {v['versao']}.")
    return list(dict.fromkeys(frases))


def todos(inv):
    """Tudo o que merece atenção, com o que a pessoa descartou. O mais grave e mais certo vem primeiro.

    O item mais novo vale mais.
    """
    unicos, portas, sistemas = {}, maquinas(inv), _sistemas(inv)
    for item in inv.itens:
        if item.r is None:
            novos = _da_ficha(item)
        else:
            novos = [*_dos_alertas(item), *_das_versoes(inv, item, portas, sistemas)]
        for a in novos:
            if antes := unicos.get((a.maquina, a.titulo)):  # o mesmo problema em outra porta
                a.porta = ", ".join(dict.fromkeys(p for p in (*antes.porta.split(", "), a.porta) if p))
                if antes.item is a.item:
                    a.prova = list(dict.fromkeys([*antes.prova, *a.prova]))[:MAX_PROVA]
            unicos[a.maquina, a.titulo] = a
    for chave, a in unicos.items():
        if a.certeza.nivel == certeza.A_CONSULTAR:
            continue  # antes da consulta, ninguém sabe o que está descartando
        a.decisao = inv.decisoes.get(chave, "")
        a.certeza = certeza.depois_da_decisao(a.certeza, a.decisao)
    return sorted(unicos.values(), key=lambda a: (a.nivel, -a.certeza.nivel))


def achados(inv):
    """O que vai para o relatório: tudo, menos o que a pessoa marcou que não se aplica."""
    return [a for a in todos(inv) if a.decisao != certeza.DESCARTOU]


def descartados(inv):
    """O que a pessoa marcou que não se aplica. O relatório conta que isso apareceu."""
    return [a for a in todos(inv) if a.decisao == certeza.DESCARTOU]


def etapas(inv):
    """[(etapa, situação, comando)]. situação é "feita", "falta" ou "sem domínio"."""
    feitas, comandos, tem_dominio = set(), {}, False
    for item in inv.itens:
        if item.comparacao:
            continue  # um scan antigo não diz o que foi feito nesta investigação
        if item.r is None:
            tem_dominio = True
            respondeu = {f for f in dominio.FONTES if isinstance(item.ficha.get(f), dict)}
            feitas |= {i for i, f in enumerate(("registro", "dns", "nomes")) if f in respondeu}
            continue
        tem_dominio = tem_dominio or bool(item.r["dominio"])
        if t := item.r["trilha"]:
            feitas.add(t["atual"])
            comandos |= {i: e["comando"] for i, e in enumerate(t["etapas"]) if e["comando"]}
        if item.r["portas"]:  # quem viu as portas já sabe que a máquina está ligada
            feitas |= {trilha.MAQUINAS, trilha.PORTAS}
    lista = []
    for i, e in enumerate(trilha.ETAPAS):
        de_dominio = i < trilha.MAQUINAS
        situacao = "feita" if i in feitas else "sem domínio" if de_dominio and not tem_dominio else "falta"
        lista.append((e, situacao, comandos.get(i) or f"{e['exemplo']} (exemplo)"))
    return lista


def mapa(inv):
    """[(máquina, portas abertas, programas com versão, o que falta)] do que já foi testado."""
    todas = maquinas(inv)
    linhas = []
    for maquina in dict.fromkeys([*todas, *rede(inv)]):
        portas = todas.get(maquina, {})
        abertas = {p: programa for p, (estado, programa) in portas.items() if estado == "open"}
        com_versao = [p for p, programa in abertas.items() if re.search(r"\d", programa)]
        faltam = [f"versão da {p}" for p in abertas if p not in com_versao]
        if not portas:
            faltam.append("portas")
        elif not _todas_as_portas(inv, maquina):
            faltam.append("as portas menos comuns (nmap -p-)")
        linhas.append((maquina, ", ".join(abertas) or "nenhuma vista", len(com_versao), ", ".join(faltam)))
    return linhas


def _todas_as_portas(inv, maquina):
    """A pessoa selecionou um comando que testa todas as portas desta máquina?"""
    return any(
        re.search(r"\s(?:-p-|-p\s*1-65535)(?:\s|$)", item.comando)
        and maquina in maquinas_do_resultado(item.r)
        for item in inv.itens
        if item.r
    )


FABRICANTE = re.compile(r"^MAC Address: (\S+) \((.+)\)$")
VIZINHO = re.compile(r"^([\d.]+)\s+((?:[\da-fA-F]{2}:){5}[\da-fA-F]{2})\s+(.+)$")
ALVO_NMAP = re.compile(r"^Nmap scan report for (?:(\S+) \(([^)]+)\)|(\S+))$")


def _secoes(inv):
    """(ferramenta, alvo, linhas) de cada resultado: uma seleção pode ter vários comandos."""
    return [secao for item in inv.itens if item.r for secao in item.r["secoes"]]


def rede(inv):
    """{IP: {nome, fabricante}} das máquinas que responderam, pelo nmap, arp-scan e nbtscan."""
    vistas = {}
    for ferramenta, _, linhas in _secoes(inv):
        atual = None
        for linha in map(str.strip, linhas if ferramenta in tipo_maquina.COMECOS else ()):
            if ferramenta == "nbtscan" and (m := leitor_smb.NBT.match(linha)):
                vistas.setdefault(m[1], {"nome": "", "fabricante": ""})["nome"] = m[2]
            elif ferramenta == "arp-scan" and (m := VIZINHO.match(linha)):
                vistas.setdefault(m[1], {"nome": "", "fabricante": ""})["fabricante"] = m[3]
            elif m := ALVO_NMAP.match(linha):
                atual = vistas.setdefault(m[2] or m[3], {"nome": "", "fabricante": ""})
                atual["nome"] = m[1] or atual["nome"]
            elif atual and (m := FABRICANTE.match(linha)):
                atual["fabricante"] = m[2]
    return vistas


def tipos(inv):
    """{máquina: (tipo provável, [motivos])}, somando as pistas de todos os resultados."""
    pistas = [
        tipo_maquina.evidencias("\n".join(linhas), ferramenta, maquina_do_alvo(alvo) if alvo else None)
        for ferramenta, alvo, linhas in _secoes(inv)
        if FERRAMENTAS[ferramenta].get("alvo", "rede") == "rede"
    ]
    return {m: t for m, e in tipo_maquina.juntar(pistas).items() if (t := tipo_maquina.supor(e))}
