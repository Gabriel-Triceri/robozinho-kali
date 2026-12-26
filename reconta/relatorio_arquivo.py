"""Monta o relatório de reconhecimento e grava em .pdf, .html ou .md.

montar() decide o conteúdo e a ordem, no formato usado em relatórios profissionais: capa, resumo
executivo, escopo, tabela de achados, achados detalhados e anexos. Cada formato só desenha as peças.

O resultado de um scan traz textos que o servidor do alvo escolheu. Por isso, tudo passa por limpo() e
pelo escape de cada formato: nada do que veio do alvo vira título, link ou código no relatório.
"""

import base64
import contextlib
import datetime
import html
import os
import re
import unicodedata
from typing import NamedTuple

import certeza
import comparar
import dois_scans
import investigacao as inv_
import mapa_rede
import progresso
import reteste
import scan_salvo
import segredos
from comum import SEM_CORES
from rede import VERSAO

TITULO = "Relatório de Reconhecimento"
SIGILO = "Confidencial. Contém dados sobre a segurança do alvo. Compartilhe só com quem precisa."
SEVERIDADES = {  # nível: (nome, cor, critério)
    inv_.CRITICA: ("Crítica", "#7b1c2e", "Falha desta versão já usada em ataques reais, segundo a CISA."),
    inv_.ALTA: ("Alta", "#c0392b", "Acesso ou dados expostos sem senha, ou falha conhecida grave."),
    inv_.MEDIA: ("Média", "#b36b00", "Proteção fraca, programa sem suporte ou falha de gravidade média."),
    inv_.BAIXA: ("Baixa", "#2e7d4f", "Boa prática ausente, com impacto limitado."),
    inv_.INFORMATIVA: ("Informativa", "#4f6b7d", "Registro para acompanhamento."),
}
PRAZOS = (  # (prazo, níveis)
    ("Imediato", (inv_.CRITICA, inv_.ALTA)),
    ("Curto prazo", (inv_.MEDIA,)),
    ("Quando possível", (inv_.BAIXA,)),
    ("Próximo teste", (inv_.INFORMATIVA,)),
)
MAX_ACOES = 5  # recomendações citadas em cada prazo do resumo
MAX_ANEXO = 80  # linhas de cada resultado no anexo
MAX_MUDANCAS = 300  # linhas da tabela de cada comparação de scans
MAX_CELULA = 700  # letras em uma célula de tabela
AZUL = "#12344d"
FAIXA_DE_IPS = re.compile(r"[0-9.]+[-/,*]")  # um alvo do nmap com vários endereços
FIGURA = {"larg": 1400, "alt": 1050, "letra": 24, "so_desenho": True}  # fica legível na largura do papel
CSS = f"""
@page{{size:A4;margin:18mm}}
body{{font:15px/1.55 "Liberation Sans",Arial,sans-serif;color:#1d2730;
  max-width:860px;margin:0 auto 40px;padding:0 24px}}
.capa{{background:{AZUL};color:#fff;margin:0 -24px 24px;padding:90px 24px 60px}}
.capa h1{{font-size:38px;line-height:1.15;margin:0 0 12px;color:#fff}}
h2,h3{{color:{AZUL}}}h2{{margin:40px 0 12px;font-size:23px}}h3{{margin:24px 0 8px;font-size:17px}}
table{{border-collapse:collapse;width:100%;margin:8px 0 18px;font-size:14px}}
th{{background:{AZUL};color:#fff;text-align:left;padding:7px 9px}}
td{{border:1px solid #c3ccd2;padding:7px 9px;vertical-align:top;overflow-wrap:anywhere}}
.r{{background:#eef2f5;font-weight:bold;width:130px}}.s{{color:#fff;font-weight:bold;text-align:center}}
.achado{{break-inside:avoid}}.achado th{{font-size:16px}}.achado th:last-child{{text-align:right}}
.suave{{color:#5b6872;font-size:13px}}
.contas{{display:flex;gap:10px;margin:14px 0 22px}}
.contas div{{flex:1;color:#fff;text-align:center;padding:10px 0;font-size:13px}}
.contas b{{display:block;font-size:27px;line-height:1.1}}
pre{{font:12px/1.45 "Liberation Mono",monospace;background:#f4f6f8;border:1px solid #c3ccd2;
  margin:4px 0;padding:8px;white-space:pre-wrap;overflow-wrap:anywhere}}
.nova{{break-before:page}}
@media print{{body{{max-width:none;margin:0;padding:0}}.capa{{margin:0 0 24px}}
  *{{print-color-adjust:exact;-webkit-print-color-adjust:exact}}}}
"""


REGRAS = (  # o navegador não carrega nem roda nada de fora
    "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
)
COM_IMAGEM = REGRAS.replace("'none';", "'none'; img-src data:;")  # só a imagem que já está no arquivo


class Severidade(NamedTuple):
    """Célula com a cor da severidade."""

    nivel: int


class Evidencia(NamedTuple):
    """Célula com o trecho do resultado e a legenda."""

    trecho: str
    legenda: str


class Links(NamedTuple):
    """Célula com referências: [(código, nome, endereço)]."""

    lista: list


def limpo(texto):
    """Sem segredos, cores do terminal ou caracteres invisíveis, que poderiam esconder ou inverter o texto."""
    texto = SEM_CORES.sub("", str(texto))
    texto = "".join(c for c in texto if c in "\n\t" or unicodedata.category(c) not in ("Cc", "Cf"))
    return segredos.esconder(texto)[0]


def cortar(texto):
    """Texto limpo que cabe em uma célula."""
    texto = limpo(texto)
    return texto[:MAX_CELULA] + "…" if len(texto) > MAX_CELULA else texto


class Html:
    """Desenha as peças em HTML."""

    tem_figura = True

    def __init__(self, inv):
        self.partes = [
            "<!DOCTYPE html>",
            '<html lang="pt-BR"><head><meta charset="utf-8">',
            REGRAS,
            '<meta name="viewport" content="width=device-width">',
            f"<title>{TITULO}: {self.texto(inv.nome)}</title><style>{CSS}</style></head><body>",
        ]

    @staticmethod
    def texto(t):
        """Texto comum, com as quebras de linha."""
        return html.escape(cortar(t)).replace("\n", "<br>")

    def capa(self, nome, linhas):
        """Título e dados do trabalho."""
        self.partes.append(f'<div class="capa"><h1>{TITULO}</h1>{self.texto(nome)}</div>')
        self._campos(linhas)
        self.paragrafo(SIGILO, True)

    def titulo(self, t, nivel=1, nova_pagina=False):
        """Título de uma parte."""
        classe = ' class="nova"' if nova_pagina else ""
        self.partes.append(f"<h{nivel + 1}{classe}>{self.texto(t)}</h{nivel + 1}>")

    def paragrafo(self, t, suave=False):
        """Um parágrafo. suave deixa o texto menor e mais claro."""
        self.partes.append(f"<p{' class=suave' if suave else ''}>{self.texto(t)}</p>")

    def contas(self, quantos):
        """Um quadro por severidade. quantos é {nível: número}."""
        quadros = "".join(
            f'<div style="background:{SEVERIDADES[n][1]}"><b>{q}</b>{SEVERIDADES[n][0]}</div>'
            for n, q in quantos.items()
        )
        self.partes.append(f'<div class="contas">{quadros}</div>')

    def _celula(self, c, classe=""):
        if isinstance(c, Severidade):
            nome, cor, _ = SEVERIDADES[c.nivel]
            return f'<td class="s" style="background:{cor}">{nome}</td>'
        if isinstance(c, Evidencia):
            trecho = html.escape(limpo(c.trecho))
            return f'<td><pre>{trecho}</pre><span class="suave">{self.texto(c.legenda)}</span></td>'
        if isinstance(c, Links):
            links = "<br>".join(
                f'<a href="{url}">{cod}</a>, {self.texto(nome)}' for cod, nome, url in c.lista
            )
            return f"<td>{links}</td>"
        return f"<td{classe}>{self.texto(c)}</td>"

    def tabela(self, cabecalho, linhas, larguras=None):
        """Tabela com cabeçalho. larguras só é usada no PDF."""
        topo = "".join(f"<th>{self.texto(c)}</th>" for c in cabecalho)
        corpo = "".join("<tr>" + "".join(map(self._celula, x)) + "</tr>" for x in linhas)
        self.partes.append(f"<table><thead><tr>{topo}</tr></thead>{corpo}</table>")

    def _campos(self, campos, topo="", classe=""):
        corpo = "".join(
            f'<tr><td class="r">{self.texto(nome)}</td>{self._celula(valor)}</tr>' for nome, valor in campos
        )
        self.partes.append(f"<table{classe}>{topo}{corpo}</table>")

    def achado(self, titulo, nivel, campos):
        """Tabela de um achado, com a faixa na cor da severidade."""
        nome, cor, _ = SEVERIDADES[nivel]
        cor = f'style="background:{cor}"'
        topo = f'<tr><th colspan="2" {cor}>{self.texto(titulo)} ({nome})</th></tr>'
        self._campos(campos, topo, ' class="achado"')

    def codigo(self, t):
        """Trecho do terminal."""
        self.partes.append(f"<pre>{html.escape(limpo(t))}</pre>")

    def figura(self, imagem_png, descricao):
        """Uma imagem, guardada no próprio arquivo. descricao é para quem usa leitor de tela."""
        self.partes = [COM_IMAGEM if p == REGRAS else p for p in self.partes]
        dados = base64.b64encode(imagem_png).decode()
        self.partes.append(
            f'<img src="data:image/png;base64,{dados}" alt="{html.escape(cortar(descricao))}"'
            ' style="display:block;width:100%;height:auto;break-inside:avoid">'
        )

    def fim(self, dados=b""):
        """O arquivo inteiro. dados fica em um comentário, que não aparece para quem lê."""
        return "\n".join([*self.partes, f"<!-- {dados.decode()} -->", "</body></html>", ""]).encode()


class Markdown:
    """Desenha as peças em Markdown."""

    tem_figura = False

    def __init__(self, inv):
        self.partes = []

    @staticmethod
    def linha(t):
        """Texto em uma linha só, sem nada que o Markdown entenda como comando."""
        t = " ".join(cortar(t).split())
        t = re.sub(r"([\\`*_{}\[\]<>|#~])", r"\\\1", t)
        return re.sub(r"(?i)(https?|ftp|mailto|www)([:.])", lambda m: f"{m[1]}&#{ord(m[2])};", t)  # sem link

    def texto(self, t):
        """Texto comum, com as quebras de linha."""
        return "  \n".join(self.linha(x) for x in limpo(t).split("\n"))

    def capa(self, nome, linhas):
        """Título e dados do trabalho."""
        self.partes.append(f"# {TITULO}")
        self.paragrafo(nome)
        self.tabela(["Dado", "Valor"], linhas)
        self.paragrafo(SIGILO)

    def titulo(self, t, nivel=1, nova_pagina=False):
        """Título de uma parte."""
        self.partes.append(f"{'#' * (nivel + 1)} {self.linha(t)}")

    def paragrafo(self, t, suave=False):
        """Um parágrafo."""
        self.partes.append(self.texto(t))

    def contas(self, quantos):
        """Quantos achados há em cada severidade."""
        self.tabela(["Severidade", "Achados"], [(Severidade(n), q) for n, q in quantos.items()])

    def _celula(self, c):
        if isinstance(c, Severidade):
            return SEVERIDADES[c.nivel][0]
        if isinstance(c, Links):
            return ", ".join(f"[{cod}]({url}) ({self.linha(nome)})" for cod, nome, url in c.lista)
        return self.linha(c)

    def tabela(self, cabecalho, linhas, larguras=None):
        """Tabela com cabeçalho."""
        prontas = [[self._celula(c) for c in x] for x in (cabecalho, *linhas)]
        prontas.insert(1, ["---"] * len(cabecalho))
        self.partes.append("\n".join("| " + " | ".join(x) + " |" for x in prontas))

    def achado(self, titulo, nivel, campos):
        """Título, severidade e um parágrafo por campo."""
        self.titulo(f"{titulo} ({SEVERIDADES[nivel][0]})", 2)
        for nome, valor in campos:
            if isinstance(valor, Evidencia):
                self.partes.append(f"**{nome}:** {self.linha(valor.legenda)}")
                self.codigo(valor.trecho)
            else:
                texto = self._celula(valor) if isinstance(valor, Links) else self.texto(valor)
                self.partes.append(f"**{nome}:** {texto}")

    def codigo(self, t):
        """Trecho do terminal. A cerca é maior que qualquer sequência de crases do texto."""
        t = limpo(t)
        cerca = "`" * max(3, 1 + max((len(x) for x in re.findall(r"`+", t)), default=0))
        self.partes.append(f"{cerca}\n{t}\n{cerca}")

    def figura(self, imagem_png, descricao):
        """Não desenha nada: a tabela de máquinas já diz tudo."""

    def fim(self, dados=b""):
        """O arquivo inteiro. dados fica em um comentário, que não aparece para quem lê."""
        return "\n\n".join([*self.partes, f"<!-- {dados.decode()} -->", ""]).encode()


def _pdf(inv):
    from relatorio_pdf import Pdf  # só o PDF precisa da parte gráfica

    return Pdf(inv)


FORMATOS = {".pdf": _pdf, ".html": Html, ".md": Markdown}


def _referencias(codigos):
    guia = "https://owasp.org/www-project-web-security-testing-guide/"
    return Links(
        [
            (
                c,
                inv_.REFERENCIAS["nomes"][c],
                f"https://cwe.mitre.org/data/definitions/{c[4:]}.html" if c.startswith("CWE") else guia,
            )
            for c in codigos
        ]
    )


def _juntar(lista):
    """a, b e c."""
    return " e ".join(filter(None, [", ".join(lista[:-1]), lista[-1]])) if lista else ""


def _periodo(inv):
    horas = [inv.inicio, *(x.hora for x in inv.itens)]
    comeco, fim = min(horas), max(horas)
    if comeco.date() == fim.date():
        return f"{comeco:%d/%m/%Y}, das {comeco:%H:%M} às {fim:%H:%M}"
    return f"{comeco:%d/%m/%Y %H:%M} a {fim:%d/%m/%Y %H:%M}"


def _ativo(a):
    return f"{a.maquina}, porta{'s' if ',' in a.porta else ''} {a.porta}" if a.porta else a.maquina


def _alvos(inv):
    """{alvo: ferramentas usadas nele, sem repetir}."""
    alvos = {}
    for item in inv.itens:
        if item.comparacao:
            alvos.setdefault("máquinas dos scans comparados", {})["comparação de scans salvos"] = True
            continue
        if item.r is None:
            alvos.setdefault(item.dominio, {})["fontes públicas, sem contato com o site"] = True
            continue
        vistos = dict.fromkeys(m for m, _ in inv_.por_maquina(item.r))  # na ordem do resultado
        vistos |= dict.fromkeys(inv_.maquinas_do_resultado(item.r))
        if len(vistos) > 1:  # um resultado de rede: o alvo do comando é a rede, não uma máquina
            vistos.pop(inv_.SEM_ALVO, None)
            respondeu = {
                inv_.endereco_do_titulo(b["titulo"])
                for b in item.r["blocos"]
                if b["tipo"] == "secao" and b["titulo"].startswith("Resultado de ")
            }
            alvo = item.r["alvo"] or ""
            if FAIXA_DE_IPS.match(alvo) and inv_.maquina_do_alvo(alvo) not in respondeu:
                vistos.pop(inv_.maquina_do_alvo(alvo), None)  # 10.0.0.0, de 10.0.0.0/24, não é uma máquina
        for alvo in vistos:
            alvos.setdefault(alvo, {})[item.r["ferramenta"]] = True
    return alvos


def _alvo_curto(inv):
    """O alvo que a pessoa escreveu ou os primeiros dos resultados, dizendo quantos ficaram de fora."""
    alvos = list(_alvos(inv))
    if inv.alvo or len(alvos) <= 4:
        return inv.alvo or _juntar(alvos)
    return f"{', '.join(alvos[:4])} e mais {len(alvos) - 4}"


def _executivo(d, inv, achados):
    d.titulo("1. Resumo executivo", nova_pagina=True)
    alvo = _alvo_curto(inv)
    d.paragrafo(
        f"Este relatório apresenta o reconhecimento de {alvo}. O objetivo foi identificar serviços expostos e"
        " pontos fracos visíveis, sem explorar nenhuma falha."
    )
    graves = [a for a in achados if a.nivel <= inv_.ALTA]
    n = len(achados)
    texto = f"{'Foi encontrado 1 ponto' if n == 1 else f'Foram encontrados {n} pontos'}." if n else ""
    certos = [a for a in graves if a.certeza.nivel == certeza.CONFIRMADO]
    if certos:
        verbo = "Um pede" if len(certos) == 1 else f"{len(certos)} pedem"
        texto += f" {verbo} ação imediata, por ter severidade crítica ou alta: {_nomes(certos)}."
    if incertos := [a for a in graves if a not in certos]:
        verbo = (
            "Um pode ser grave, mas precisa"
            if len(incertos) == 1
            else (f"{len(incertos)} podem ser graves, mas precisam")
        )
        texto += f" {verbo} de conferência no servidor: {_nomes(incertos)}."
    if n and not graves:
        texto += " Nenhum tem severidade crítica ou alta."
    if not texto and inv.itens and all(item.comparacao for item in inv.itens):
        texto = "Só foram comparados scans salvos. Nenhum resultado foi analisado em detalhe."
    if not texto and inv_.descartados(inv):
        texto = "O que chamou a atenção foi marcado como não se aplica. A lista está na parte 3."
    d.paragrafo(
        texto or "Nada chamou a atenção nos resultados analisados. Isso não prova que o alvo é seguro."
    )
    if n_sem := len(inv_.sem_consulta(inv)):
        quais = (
            f"{n_sem} programas não foram consultadas" if n_sem > 1 else "1 programa não foram consultadas"
        )
        d.paragrafo(f"As falhas conhecidas de {quais}. A severidade pode subir depois da consulta.")
    if inv.anterior:
        d.paragrafo(
            f"Comparação com o relatório de {inv.anterior.data}: {reteste.frase(inv)}, de um total de"
            f" {len(inv.anterior.pontos)}."
        )
    for item in inv.itens:
        if item.comparacao:
            c, ressalva = item.comparacao, ""
            if any(m.tipo == dois_scans.INCERTA for m in c.mudancas):
                ressalva = " Parte não deu para confirmar."
            elif c.avisos:
                ressalva = " Os dois scans não foram iguais, e isso limita a conclusão."
            d.paragrafo(
                f"Comparação de {c.antes.arquivo} com {c.depois.arquivo}: {item.detalhe}.{ressalva} Os"
                " detalhes estão no anexo Comparação de scans."
            )
    if achados:
        _numeros_e_acoes(d, achados)
    if bons := inv_.positivos(inv):
        d.titulo("Pontos positivos", 2)
        d.paragrafo("\n".join(bons))


def _nomes(achados):
    """Os primeiros achados, em uma frase."""
    nomes = [f"{a.titulo} ({a.maquina})" for a in achados[:4]]
    return f"{', '.join(nomes)} e mais {len(achados) - 4}" if len(achados) > 4 else _juntar(nomes)


def _acao(a):
    """A recomendação. Em uma pista, conferir vem antes de mexer."""
    recomendacao = a.recomendacao.split("\n")[0]
    return f"Confira antes. {recomendacao}" if a.certeza.nivel == certeza.PISTA else recomendacao


def _numeros_e_acoes(d, achados):
    d.contas({nivel: sum(a.nivel == nivel for a in achados) for nivel in SEVERIDADES})
    acoes = []
    for prazo, niveis in PRAZOS:
        lista = list(dict.fromkeys(_acao(a) for a in achados if a.nivel in niveis))
        if lista:
            sobra = len(lista) - MAX_ACOES
            mais = [f"E mais {sobra}, nos achados detalhados."] if sobra > 0 else []
            acoes.append((prazo, "\n".join(lista[:MAX_ACOES] + mais)))
    d.titulo("Recomendações principais", 2)
    d.tabela(["Prazo sugerido", "Ação"], acoes, (22, 78))


def _escopo(d, inv, mapa):
    d.titulo("2. Escopo e método")
    d.tabela(
        ["Alvo", "Como foi analisado"],
        [(alvo, ", ".join(f)) for alvo, f in _alvos(inv).items()],
        (35, 65),
    )
    d.paragrafo("Fora do escopo: exploração de falhas, teste de senhas e negação de serviço.")
    limites = [
        "As versões vêm da resposta dos serviços e podem ter sido alteradas pelo administrador.",
        "Não achar um problema não quer dizer que ele não exista.",
    ]
    if any("nmap -p-" in falta for *_, falta in mapa):
        limites.insert(0, "Nem todas as portas foram testadas.")
    d.paragrafo("Limitações: " + " ".join(limites))


def _comparacao(d, inv):
    """O que mudou desde o relatório anterior."""
    d.titulo(f"Comparação com o relatório de {inv.anterior.data}", 2)
    linhas = [(p.nome, _ativo(p), Severidade(p.nivel), situacao) for p, situacao in reteste.conferir(inv)]
    linhas += [(a.titulo, _ativo(a), Severidade(a.nivel), "Novo") for a in reteste.novos(inv)]
    if linhas:
        d.tabela(["Achado", "Ativo", "Severidade", "Situação"], linhas, (37, 26, 17, 20))
    d.paragrafo(
        '"Não aparece mais" quer dizer que o mesmo comando rodou de novo, a máquina respondeu e o achado não'
        " veio no resultado. Não é prova de que a correção está completa.",
        True,
    )


def _resumo_dos_achados(d, inv, achados):
    d.titulo("3. Resumo dos achados", nova_pagina=True)
    if achados:
        linhas = [
            (f"REC-{i:02}", a.titulo, _ativo(a), Severidade(a.nivel), a.certeza.nome, _acao(a))
            for i, a in enumerate(achados, 1)
        ]
        nomes = ["ID", "Achado", "Ativo", "Severidade", "Certeza", "Recomendação"]
        d.tabela(nomes, linhas, (10, 20, 17, 14, 15, 24))
    else:
        d.paragrafo("Nenhum achado.")
    if fora := inv_.descartados(inv):
        d.titulo("Não se aplica", 2)
        d.paragrafo("Apareceu nos resultados, mas quem fez a investigação marcou que não se aplica.")
        d.tabela(["Achado", "Ativo"], [(a.titulo, _ativo(a)) for a in fora], (60, 40))
    if inv.anterior:
        _comparacao(d, inv)
    if usadas := {a.certeza.nivel for a in achados}:
        d.titulo("O que cada certeza quer dizer", 2)
        linhas = [(certeza.NOMES[n], texto) for n, texto in certeza.SIGNIFICADOS.items() if n in usadas]
        d.tabela(["Certeza", "Significado"], linhas, (18, 82))
    d.titulo("Critério de severidade", 2)
    criterios = [(Severidade(n), criterio) for n, (_, _, criterio) in SEVERIDADES.items()]
    d.tabela(["Nível", "Significado"], criterios, (18, 82))
    d.paragrafo(
        "A severidade é uma sugestão do Reconta, feita só com dados de reconhecimento. Não é uma nota CVSS."
        " Quem conhece o sistema deve revisar.",
        True,
    )


def _detalhes(d, inv, achados):
    d.titulo("4. Achados detalhados", nova_pagina=True)
    for i, a in enumerate(achados, 1):
        numero = inv.itens.index(a.item) + 1
        campos = [
            ("Ativo", _ativo(a)),
            ("Descrição", a.descricao),
            ("Risco", a.risco),
            ("Certeza", f"{a.certeza.nome}. {a.situacao}"),
        ]
        if a.certeza.confirmar:
            campos.append(("Como confirmar", f"{a.certeza.confirmar} {a.certeza.comando}".strip()))
        if a.prova:
            legenda = f"Resultado {numero}, às {a.item.hora:%H:%M}: {a.item.comando}"
            campos.append(("Evidência", Evidencia("\n".join(a.prova), legenda)))
        campos.append(("Recomendação", a.recomendacao))
        if a.codigos:
            campos.append(("Referências", _referencias(a.codigos)))
        d.achado(f"REC-{i:02}: {a.titulo}", a.nivel, campos)


def _dois_scans(d, comparacao):
    """O que mudou entre dois scans salvos."""
    antes, depois = comparacao.antes, comparacao.depois
    d.titulo(dois_scans.titulo(comparacao), 2)
    d.tabela(
        ["Scan", "Arquivo", "Data", "Comando"],
        [
            (nome, s.arquivo, dois_scans.quando(s), s.comando or "não está no arquivo")
            for nome, s in (("Antes", antes), ("Depois", depois))
        ],
        (12, 26, 22, 40),
    )
    if comparacao.avisos:
        d.paragrafo("Compare com cuidado:\n" + "\n".join(comparacao.avisos))
    mudancas = comparacao.mudancas
    if mudancas:
        linhas = [
            (m.maquina, f"{dois_scans.nome_do_tipo(m)}: {m.texto}", m.antes, m.depois)
            for m in mudancas[:MAX_MUDANCAS]
        ]
        d.tabela(["Máquina", "Mudança", "Antes", "Depois"], linhas, (21, 35, 22, 22))
    if len(mudancas) > MAX_MUDANCAS:
        d.paragrafo(f"Mostrei {MAX_MUDANCAS} de {len(mudancas)} mudanças.", True)


def _imagem_do_mapa(d, inv):
    """(PNG, descrição) do mapa da rede, ou None se não houver mapa ou como desenhar."""
    mapa = mapa_rede.da_investigacao(inv) if d.tem_figura else None
    if not mapa:
        return None
    try:
        import desenho_mapa  # precisa do Cairo, que pode faltar

        png = desenho_mapa.png(mapa, **FIGURA)
    except (ImportError, ValueError):
        return None
    redes = [r.texto for r in mapa.redes]
    mais = f" e mais {len(redes) - 4}" if len(redes) > 4 else ""
    return png, f"{len(mapa.nos)} máquinas. Redes: {'; '.join(redes[:4])}{mais}."


def _o_que_falta(d, inv, mapa):
    """O que já foi visto de cada máquina. Com uma máquina só, basta a lista do que falta."""
    antigas = {m: falta for m, _, _, falta in mapa}
    da_rede = mapa_rede.da_investigacao(inv)
    respostas = [item.r for item in inv.itens if item.r]
    passos = progresso.calcular(respostas, da_rede, inv.marcados) if da_rede else {}
    if not passos:
        d.tabela(
            ["Máquina", "Falta ver"], [(m, f or "nada desta lista") for m, f in antigas.items()], (30, 70)
        )
        return
    linhas, nomes = [], {no.endereco: no.nome for no in da_rede.nos}
    do_nome = {nome.lower(): m for m, nome in nomes.items() if nome}
    escritas = {}
    for m in antigas:  # o mesmo endereço pode estar escrito de dois jeitos, ou só pelo nome
        escritas.setdefault(do_nome.get(m.lower(), m), []).append(m)
    for m in dict.fromkeys([*escritas, *passos]):
        falta = ", ".join(dict.fromkeys(antigas[x] for x in escritas.get(m, ()) if antigas[x]))
        if m not in passos:  # este computador, ou portas sem a linha da máquina
            linhas.append((m, "não sei", "não sei", "não sei", "não sei", falta or "nada desta lista"))
            continue
        p = {x.chave: x for x in passos[m]}
        partes = [] if p[progresso.COMUNS].visto else [_faltam_comuns(p[progresso.COMUNS].parcial)]
        if not p[progresso.VERSAO].visto:
            partes += [
                x
                for x in falta.split(", ")
                if x.startswith("versão da")
                # sem lista, só falta a da impressora, que o nmap pula
                and int(x.split()[2].split("/")[0]) in (p[progresso.VERSAO].portas or progresso.IMPRESSORA)
            ]
        if not p[progresso.TODAS].visto:
            partes.append("as portas menos comuns (nmap -p-)")
        if not p[progresso.UDP].visto:
            partes.append("as portas UDP")
        resto = ", ".join(filter(None, partes)) or "nada desta lista"
        linhas.append((m, *(_situacao(p[c]) for c in progresso.ORDEM), resto))
    d.paragrafo("Vale só para o que está como visto. O que falta não quer dizer que está seguro.")
    d.tabela(["Máquina", "Comuns", "Versão", "Todas", "UDP", "Falta ver"], linhas, (20, 11, 11, 11, 11, 36))


def _faltam_comuns(parcial):
    """parcial é o que já foi visto delas, como "só 100 portas vistas"."""
    quantas = re.match(r"só (\d+|algumas) portas", parcial)
    return "as portas mais comuns" + (f" (só {quantas[1]} vistas)" if quantas else "")


def _situacao(passo):
    if passo.detalhe == progresso.MARCADO:
        return "marcado à mão"
    return "visto" if passo.visto else "falta"


def _anexos(d, inv, mapa):
    maquinas, rede, figura = inv_.maquinas(inv), inv_.rede(inv), _imagem_do_mapa(d, inv)
    letras = iter("ABCDEFG")

    def anexo(nome, primeiro=False):
        d.titulo(f"Anexo {next(letras)}. {nome}", nova_pagina=primeiro)

    anexo("Linha do tempo", True)
    d.tabela(
        ["Nº", "Quando", "Comando ou fonte", "Nota"],
        [(i, f"{x.hora:%d/%m %H:%M}", x.comando, x.nota) for i, x in enumerate(inv.itens, 1)],
        (7, 17, 46, 30),
    )
    if rede or figura:
        anexo("Máquinas encontradas", bool(figura))  # em página nova, a figura sempre cabe
    if figura:
        png, descricao = figura
        d.titulo("Mapa da rede", 2)
        d.paragrafo(descricao, True)
        d.figura(png, f"Mapa da rede: {descricao}")
        d.paragrafo(
            "As linhas dizem só que as máquinas estão na mesma faixa de endereços. Não mostram cabos. "
            "Em amarelo, as que têm algo para ver com cuidado. O tipo é uma suposição.",
            True,
        )
    if rede:
        tipos = inv_.tipos(inv)
        linhas = [
            (
                ip,
                tipos[ip][0] if ip in tipos else "não sei",
                x["nome"] or "não informado",
                x["fabricante"] or "não informado",
                ", ".join(p for p, (e, _) in maquinas.get(ip, {}).items() if e == "open") or "nenhuma vista",
            )
            for ip, x in rede.items()
        ]
        d.tabela(
            ["Endereço", "Tipo provável", "Nome", "Fabricante", "Portas abertas"],
            linhas,
            (19, 22, 18, 21, 20),
        )
        d.paragrafo("O tipo é uma suposição, feita pelas portas, programas e fabricante.", True)
    if maquinas:
        anexo("Portas e serviços")
    for maquina, portas in maquinas.items():
        d.titulo(maquina, 2)
        d.tabela(
            ["Porta", "Situação", "Programa ou serviço"],
            [(p, comparar.ESTADOS.get(e, e), prog or "não identificado") for p, (e, prog) in portas.items()],
            (18, 24, 58),
        )
    anexo("O que foi testado e o que falta")
    if mapa:
        _o_que_falta(d, inv, mapa)
    d.tabela(
        ["Etapa", "Situação", "Próximo comando"],
        [(e["nome"], s, comando if s == "falta" else "") for e, s, comando in inv_.etapas(inv)],
        (32, 20, 48),
    )
    if comparacoes := [item.comparacao for item in inv.itens if item.comparacao]:
        anexo("Comparação de scans")
        for comparacao in comparacoes:
            _dois_scans(d, comparacao)
    anexo("Resultados completos", True)
    for i, item in enumerate(inv.itens, 1):
        d.titulo(f"Resultado {i}: {item.titulo}", 2)
        if item.comparacao:
            d.paragrafo("Está no anexo Comparação de scans.")
            continue
        if item.extras:
            d.paragrafo("\n".join(item.extras))
        texto = scan_salvo.sem_comando(item.texto).split("\n")
        d.codigo("\n".join(texto[:MAX_ANEXO]))
        if len(texto) > MAX_ANEXO:
            d.paragrafo(f"Mostrei {MAX_ANEXO} de {len(texto)} linhas.", True)
    d.paragrafo(f"Feito com o Reconta {VERSAO}, a partir de resultados selecionados pela pessoa.", True)


def montar(inv, formato):
    """Conteúdo do arquivo, em bytes. formato é ".pdf", ".html" ou ".md"."""
    d, achados, mapa = FORMATOS[formato](inv), inv_.achados(inv), inv_.mapa(inv)
    d.capa(
        inv.nome,
        [
            ("Alvo", _alvo_curto(inv) or "não informado"),
            ("Período", _periodo(inv)),
            ("Autorização", inv.autorizacao or "não informada"),
            ("Responsável", inv.responsavel or "não informado"),
            ("Versão", f"{inv.versao}, de {datetime.date.today():%d/%m/%Y}"),
        ],
    )
    _executivo(d, inv, achados)
    _escopo(d, inv, mapa)
    _resumo_dos_achados(d, inv, achados)
    if achados:
        _detalhes(d, inv, achados)
    _anexos(d, inv, mapa)
    return d.fim(reteste.guardar(inv))


def nome_sugerido(inv, formato):
    """Nome de arquivo sem acento nem espaço."""
    simples = unicodedata.normalize("NFKD", inv.nome).encode("ascii", "ignore").decode().lower()
    return f"relatorio-{re.sub(r'[^a-z0-9]+', '-', simples).strip('-')[:60] or 'reconhecimento'}{formato}"


def salvar(inv, caminho, formato):
    """Grava o arquivo, que só o usuário pode ler, e devolve o caminho. Lança OSError."""
    if not caminho.lower().endswith(formato):
        caminho += formato
    caminho = os.path.realpath(caminho)  # se for um atalho, grava no arquivo de verdade
    conteudo = montar(inv, formato)
    parte = f"{caminho}.{os.getpid()}.parte"  # se faltar espaço no meio, o arquivo antigo continua inteiro
    try:
        with open(parte, "xb", opener=lambda c, m: os.open(c, m, 0o600)) as f:
            f.write(conteudo)
        os.replace(parte, caminho)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(parte)
        raise
    inv.salvo, inv.versao = True, inv.versao + 1
    return caminho
