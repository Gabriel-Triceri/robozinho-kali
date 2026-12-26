"""Monta o mapa da rede: quais máquinas responderam, em que rede, e o tipo provável de cada uma.

Não desenha nada (veja desenho_mapa.py) e não usa a internet. O scan mostra quem está na mesma faixa de
endereços, e não como as máquinas estão ligadas.
"""

import ipaddress
import re
import shlex
from dataclasses import dataclass, field
from types import SimpleNamespace

import comando_nmap
import comum
import enderecos
import investigacao
import leitor_smb
import por_servico
import progresso  # ele também usa este módulo, mas só dentro das funções
import tipo_maquina
from motor import LINHA_CMD

MAX_NO_CIRCULO = 16  # acima disso, as máquinas parecidas viram um grupo
MAX_NOME = 18  # letras de um nome no desenho
MAX_FAIXAS = 50  # faixas lidas dos comandos
RELATO = re.compile(r"Nmap scan report for (.+)")
MESMA_REDE, INTERNET, MESMA_FAIXA = "Mesma rede", "Na internet", "Mesma faixa"
OLHOU_PORTAS = re.compile(r"Not shown: \d|All \d+ scanned ports|\d+/(?:tcp|udp|sctp)\s")
SO_NOME, IPV6 = "Só pelo nome", "IPv6"
TIPOS = {  # tipo de dados/tipos.json: (ícone, plural)
    "Controlador de domínio Windows": ("windows", "controladores de domínio Windows"),
    "Computador Windows": ("windows", "computadores Windows"),
    "Servidor Linux": ("servidor", "servidores Linux"),
    "Impressora": ("impressora", "impressoras"),
    "Roteador ou equipamento de rede": ("roteador", "roteadores ou equipamentos de rede"),
    "Câmera ou gravador": ("camera", "câmeras ou gravadores"),
    "Telefone de rede": ("telefone", "telefones de rede"),
    "Aparelho da Apple": ("celular", "aparelhos da Apple"),
    "Celular ou tablet": ("celular", "celulares ou tablets"),
    "Servidor de banco de dados": ("banco", "servidores de banco de dados"),
}
TALVEZ = "Pode ser: "


@dataclass
class No:
    """Uma máquina."""

    endereco: str
    nome: str = ""
    tipo: str = ""  # "Computador Windows", ou "" quando faltam pistas
    motivos: list[str] = field(default_factory=list)
    icone: str = "duvida"  # servidor, windows, impressora, roteador, camera, banco, telefone, celular, duvida
    portas: dict = field(default_factory=dict)  # {"445/tcp": bloco do motor}, na ordem do número
    cuidado: list[str] = field(default_factory=list)  # nomes dos serviços que pedem cuidado, como SMB
    voce: bool = False  # é este computador, que também apareceu no resultado
    viu_portas: bool = False  # o scan olhou as portas. Com -sn ou arp-scan, não olha


@dataclass
class Grupo:
    """Várias máquinas do mesmo tipo, mostradas como uma só quando a rede é grande."""

    titulo: str  # "12 computadores Windows"
    icone: str
    nos: list[No]


@dataclass
class Rede:
    """Uma faixa de endereços e o que aparece em volta dela."""

    texto: str  # "192.168.56.0/24" se o comando disse, "192.168.56.x" se não
    itens: list  # No e Grupo, os que pedem cuidado primeiro
    tem_voce: bool = False  # a placa deste computador alcança todas direto, pela máscara dela
    interna: bool = True  # False: endereço público, IPv6 ou só nome
    centro: str = MESMA_FAIXA  # o que escrever acima do texto da rede, ou ""
    voce: No | None = None  # este computador, se ele está no resultado. Não entra em itens


@dataclass
class Mapa:
    """O mapa inteiro."""

    redes: list[Rede]
    nos: list[No]  # todas as máquinas, também as que estão dentro de um grupo
    cortado: bool = False  # o texto era grande demais, e só o começo foi lido


def montar(r, meus=None):
    """O Mapa de um resultado do motor, ou None se houver menos de duas máquinas.

    meus são os endereços deste computador, como em comum.redes_da_maquina.
    """
    return _mapa([r], meus)


def da_investigacao(inv, meus=None):
    """O Mapa com tudo o que a investigação já viu, ou None. Não inclui este computador."""
    return _mapa([item.r for item in inv.itens if item.r], meus, com_voce=False)


def rotulos(mapa, esconder=False, curto=False):
    """{endereço da máquina ou texto da rede: o que escrever no desenho}.

    Normalmente é o endereço inteiro. Com curto, é só o fim, como .101. Com esconder, vira "Máquina 1" e
    "Rede A", e nada do texto original aparece.
    """
    if esconder:
        prontos = {rede.texto: f"Rede {_letras(i)}" for i, rede in enumerate(mapa.redes)}
        return prontos | {no.endereco: f"Máquina {i}" for i, no in enumerate(mapa.nos, 1)}
    prontos = {rede.texto: rede.texto for rede in mapa.redes}
    if not curto:
        return prontos | {no.endereco: no.endereco for no in mapa.nos}
    ips = [no.endereco for no in mapa.nos if _versao(no.endereco) == 4]
    partes = next((n for n in (1, 2) if len({_fim(ip, n) for ip in ips}) == len(ips)), 4)
    usados = set()
    for no in mapa.nos:
        curto = _fim(no.endereco, partes) if _versao(no.endereco) == 4 else encurtado(no.endereco)
        texto, vez = curto, 1
        while texto in usados:  # dois nomes longos podem ter o mesmo começo
            vez += 1
            texto = f"{curto} ({vez})"
        usados.add(texto)
        prontos[no.endereco] = texto
    return prontos


def _letras(i):
    """0 vira A, 25 vira Z e 26 vira AA."""
    texto = ""
    i += 1
    while i:
        i, resto = divmod(i - 1, 26)
        texto = chr(65 + resto) + texto
    return texto


def _versao(endereco):
    """4, 6 ou 0, quando é um nome."""
    ip = por_servico.ler_ip(endereco)
    return ip.version if ip else 0


def _fim(ip, partes):
    """As últimas partes de um IPv4: .101 ou .56.101. Com quatro, vem inteiro."""
    return ip if partes == 4 else "." + ".".join(ip.split(".")[-partes:])


def encurtado(endereco):
    """Um nome ou IPv6 que cabe no desenho."""
    if len(endereco) <= MAX_NOME:
        return endereco
    if _versao(endereco) == 6:  # o fim é o que muda de uma máquina para outra
        return "…" + endereco[1 - MAX_NOME :]
    return endereco[: MAX_NOME - 1] + "…"


def servico_conhecido(b):
    """O nome curto do serviço de uma porta, ou "" se ele não estiver nas listas do Reconta.

    O nome vem do alvo ou do arquivo, e pode trazer o nome de uma máquina ou de uma pessoa.
    """
    nome = (b.get("nome_servico") or "").rstrip("?")
    conhecidos = por_servico.FAMILIAS.keys() | comum.BASE["servicos"].keys()
    return por_servico.nome_curto(b) if {nome, nome.removeprefix("ssl/")} & conhecidos else ""


# ---- Juntar os resultados ----


def _mapa(resultados, meus, com_voce=True):
    """O Mapa da soma dos resultados, do mais antigo para o mais novo."""
    nomes, portas, pistas = _ler(resultados)
    if len(nomes) < 2:
        return None
    meus = comum.redes_da_maquina() if meus is None else meus
    meus_ips = {str(i.ip) for i in meus}
    if not com_voce:
        nomes = {m: nome for m, nome in nomes.items() if m not in meus_ips}
        if len(nomes) < 2:
            return None
    nos = []
    for m, nome in nomes.items():
        no = _no(m, nome, portas.get(m, {}), pistas.get(m))
        no.voce = m in meus_ips
        nos.append(no)
    redes = _redes(nos, _faixas(resultados), [i.network for i in meus])
    ordem = [no for _, da_rede in redes for no in da_rede]
    return Mapa([rede for rede, _ in redes], ordem, any(map(por_servico.cortado, resultados)))


def _ler(resultados):
    """({máquina: nome}, {máquina: {porta: bloco}}, {máquina: pistas do tipo}) de todos os resultados."""
    nomes, portas, evidencias = {}, {}, []
    for r in resultados:
        _somar_nomes(nomes, por_servico.nomes_das_maquinas(r))
        for m, novas in por_servico.portas_por_maquina(r).items():
            if m != investigacao.SEM_ALVO:
                nomes.setdefault(m, "")
                juntas = portas.setdefault(m, {})
                for porta, b in novas.items():
                    juntas[porta] = por_servico._melhor(juntas.get(porta), b)
        for ferramenta, alvo, linhas in r["secoes"]:
            _somar_nomes(nomes, vizinhas(ferramenta, linhas))
            if comum.FERRAMENTAS[ferramenta].get("alvo", "rede") == "rede":
                evidencias.append(_evidencias(ferramenta, alvo, linhas))
    donos = _donos(nomes)
    vivas, fechadas = _provas(resultados, donos)
    juntas = {}
    for m, das_portas in portas.items():  # um resultado disse só o nome, e outro disse o IP
        dono = juntas.setdefault(donos.get(m, m), {})
        for porta, b in das_portas.items():
            dono[porta] = por_servico._melhor(dono.get(porta), b)
    for (m, porta), estado in fechadas.items():
        if porta in juntas.get(m, {}):
            juntas[m][porta] = {**juntas[m][porta], "estado": estado}
    vivas |= {m for m, ps in juntas.items() if any(b["estado"] in progresso.RESPOSTAS for b in ps.values())}
    pistas = tipo_maquina.juntar({donos.get(m, m): e} for achadas in evidencias for m, e in achadas.items())
    return {m: nome for m, nome in nomes.items() if m in vivas}, juntas, pistas


def _provas(resultados, donos):
    """({máquinas que responderam}, {(máquina, porta): estado} das que um scan mais novo viu fechar).

    Um nmap -sL só lista endereços, e com -Pn qualquer endereço aparece como ligado.
    """
    vivas, abertas, sumiram = set(), {}, {}
    for r in resultados:
        cortado = por_servico.cortado(r)
        for comando, (ferramenta, _, linhas) in zip(r["comandos"], r["secoes"], strict=True):
            lido, testadas = progresso._ler(comando), _testadas(comando)
            vivas |= vizinhas(ferramenta, linhas).keys()
            for escrito, nome, bloco in progresso._maquinas(linhas):
                m = endereco_unico(escrito)
                m = donos.get(m, m)
                visto = progresso._Visto()
                progresso._somar(visto, lido, m, nome, bloco)
                if visto.rede:
                    vivas.add(m)
                portas = {f"{int(p[1])}/{p[2]}": p[3] for x in bloco if (p := progresso.PORTA.match(x))}
                if testadas and not cortado and progresso._inclui(lido, m, nome):
                    for porta, estado in _escondidas(bloco, portas, *testadas, abertas.get(m, ())):
                        sumiram[m, porta] = estado
                for porta, estado in portas.items():
                    sumiram.pop((m, porta), None)
                    if estado == "open":
                        abertas.setdefault(m, set()).add(porta)
    return vivas, sumiram


def _testadas(comando):
    """(protocolo, Portas) que um comando do nmap testou, ou None se não for certo."""
    m = LINHA_CMD.match(comando)
    if not m or comum.nome_oficial(m[3]) != "nmap" or not progresso._ler(comando).certo:
        return None
    toks = comando_nmap.separar(m[4] or "")
    corte = next((i for i, tok in enumerate(toks) if re.match(r"[0-9]?[&<>|]", tok)), len(toks))
    lido = comando_nmap.ler(shlex.join(["nmap", *toks[:corte]]))
    if not lido.certo or lido.letras & (comando_nmap.ESPECIAIS | {"L"}):
        return None
    portas = comando_nmap.portas_testadas(SimpleNamespace(testadas=None), lido) or {}
    return next(iter(portas.items())) if len(portas) == 1 else None  # com dois, o total mistura os dois


def _escondidas(bloco, portas, protocolo, testadas, abertas):
    """Gera (porta, estado) das que estavam abertas e agora só entraram na conta do "Not shown"."""
    texto = [linha for linha in bloco if not linha.startswith("|")]
    contas = [c for x in texto if x.startswith("Not shown:") for c in progresso.ESCONDIDAS.findall(x)]
    total = sum(int(n) for n, *_ in contas) + sum(p.endswith(f"/{protocolo}") for p in portas)
    # se a conta não fecha, o scan parou antes ou a pessoa não selecionou todas as linhas
    if (
        not contas
        or not testadas.completa
        or total != testadas.quantas
        or any("host timeout" in linha for linha in texto)
    ):
        return
    numeros = testadas.numeros
    if not numeros and testadas.topo >= 100:
        numeros = comando_nmap.MAIS_COMUNS & ~testadas.fora
    estados = {estado for _, estado, _ in contas}
    estado = estados.pop() if len(estados) == 1 else "closed"
    for porta in abertas:
        numero, proto = por_servico.ordem_porta(porta)
        if proto == protocolo and porta not in portas and numeros >> numero & 1:
            yield porta, estado


def _somar_nomes(nomes, novos):
    """Acrescenta as máquinas, sem trocar um nome já visto por nada."""
    for m, nome in novos.items():
        nomes[m] = "".join(c for c in nome if c.isprintable()) or nomes.get(m, "")


def _donos(nomes):
    """{máquina vista só pelo nome: IP}, quando um único IP tem esse nome."""
    por_nome = {}
    for m, nome in nomes.items():
        if nome and _versao(m):
            por_nome.setdefault(por_servico.como_nome(nome), []).append(m)
    return {m: por_nome[m][0] for m in nomes if len(por_nome.get(m, ())) == 1}


def vizinhas(ferramenta, linhas):
    """{IP: nome, ou ""} das máquinas que o arp-scan e o nbtscan mostraram."""
    vistas = {}
    for linha in map(str.strip, linhas if ferramenta in ("arp-scan", "nbtscan") else ()):
        m = (leitor_smb.NBT if ferramenta == "nbtscan" else investigacao.VIZINHO).match(linha)
        if m and (ip := por_servico.ler_ip(m[1])):
            nome = m[2] if ferramenta == "nbtscan" and not m[2].startswith("<") else ""
            vistas[str(ip)] = nome[: por_servico.MAX_TEXTO] or vistas.get(str(ip), "")
    return vistas


def endereco_unico(texto):
    """O endereço escrito de um jeito só: IP sem variações, ou nome em minúsculas."""
    return str(por_servico.ler_ip(texto) or por_servico.como_nome(texto))


def _evidencias(ferramenta, alvo, linhas):
    """As pistas de tipo_maquina, com cada máquina pelo endereço usado no mapa."""
    prontas = []
    for linha in linhas:
        if m := RELATO.match(linha.strip()):  # com nome e IPv6, o tipo_maquina não veria a máquina
            linha = f"Nmap scan report for {investigacao.endereco_do_titulo(m[1])}"
        prontas.append(linha)
    alvo = None if not alvo or re.search(r"/\d+$|[,\s]|\d-\d", alvo) else investigacao.maquina_do_alvo(alvo)
    achadas = tipo_maquina.evidencias("\n".join(prontas), ferramenta, alvo)
    return tipo_maquina.juntar({endereco_unico(m): e} for m, e in achadas.items())


def _no(endereco, nome, portas, pistas):
    """A máquina pronta. Só entram as portas abertas."""
    abertas = {
        p: portas[p] for p in sorted(portas, key=por_servico.ordem_porta) if portas[p]["estado"] == "open"
    }
    tipo, motivos = "", []
    if pistas:
        fechadas = {por_servico.ordem_porta(p)[0] for p in portas.keys() - abertas.keys()}
        ainda = {**pistas, "portas": pistas["portas"] - fechadas}  # fechou depois do primeiro resultado
        tipo, motivos = tipo_maquina.supor(ainda) or ("", [])
    cuidado = {}
    for b in abertas.values():
        if por_servico._familia(b)[1].get("cuidado"):
            cuidado[por_servico.nome_curto(b)] = True
    cuidado = [c for c in cuidado if c.removesuffix("?") == c or c.removesuffix("?") not in cuidado]
    viu = bool(portas) or any(map(OLHOU_PORTAS.match, pistas["texto"] if pistas else ()))
    icone = _dados_do_tipo(tipo)[0]
    return No(endereco, nome, tipo, motivos, icone, abertas, cuidado, viu_portas=viu)


def _dados_do_tipo(tipo):
    """(ícone, plural) de um tipo, com ou sem a ressalva."""
    certo = tipo.removeprefix(TALVEZ)
    return TIPOS.get(certo[:1].upper() + certo[1:], ("duvida", ""))


# ---- Separar em redes ----


def _interno(rede):
    """A faixa ou o endereço está em uma rede interna?"""
    rede = ipaddress.ip_network(rede)
    return any(rede.version == i.version and rede.subnet_of(i) for i in enderecos.INTERNAS)


def _toca_interna(faixa):
    """A faixa tem algum endereço de uma rede interna?"""
    return any(faixa.version == i.version and faixa.overlaps(i) for i in enderecos.INTERNAS)


def _faixas(resultados):
    """As faixas IPv4 escritas nos comandos, das menores para as maiores."""
    achadas = {}
    for r in resultados:
        for alvo in [r["alvo"], *(alvo for _, alvo, _ in r["secoes"])]:
            for texto in re.split(r"[\s,]+", alvo or ""):
                try:
                    faixa = ipaddress.IPv4Network(texto, strict=False) if "/" in texto else None
                except ValueError:
                    continue
                # uma faixa que mistura rede interna e internet não diz quem está junto
                if faixa and faixa.prefixlen < 31 and (_interno(faixa) or not _toca_interna(faixa)):
                    achadas[faixa] = True
    return sorted(list(achadas)[:MAX_FAIXAS], key=lambda f: -f.prefixlen)


def _faixa_de(ip, faixas):
    """(texto, faixa) da rede de um IPv4. Sem faixa no comando, o texto não inventa o tamanho dela."""
    if faixa := next((f for f in faixas if ip in f), None):
        return str(faixa), faixa
    return f"{str(ip).rpartition('.')[0]}.x", ipaddress.ip_network(f"{ip}/24", strict=False)


def _redes(nos, faixas, meus):
    """[(Rede, [máquinas dela])]: a sua primeira, depois as internas e as maiores."""
    juntas = {}
    for no in nos:
        ip = por_servico.ler_ip(no.endereco)
        if ip and ip.version == 4:
            chave = _faixa_de(ip, faixas)
        else:
            chave = (IPV6 if ip else SO_NOME), None
        juntas.setdefault(chave, []).append(no)
    prontas = []
    for (texto, faixa), da_rede in juntas.items():
        da_rede.sort(key=_ordem)
        rede = Rede(texto, _itens([no for no in da_rede if not no.voce]))
        rede.voce = next((no for no in da_rede if no.voce), None)
        rede.interna = bool(faixa) and _interno(faixa)
        ips = [por_servico.ler_ip(no.endereco) for no in da_rede]
        rede.tem_voce = bool(faixa) and any(all(ip in minha for ip in ips) for minha in meus)
        if not faixa:
            rede.centro = ""
        elif not rede.interna and faixa.is_global:
            rede.centro = INTERNET
        elif rede.tem_voce:
            rede.centro = MESMA_REDE
        prontas.append((rede, da_rede))
    return sorted(
        prontas,
        key=lambda x: (not x[0].tem_voce, not x[0].interna, not x[0].centro, -len(x[1]), _ordem(x[1][0])),
    )


def _ordem(no):
    """Pelo número do endereço. Os nomes ficam no fim."""
    ip = por_servico.ler_ip(no.endereco)
    return (ip.version, int(ip), "") if ip else (9, 0, no.endereco)


def _itens(nos):
    """O que aparece em volta da rede: até MAX_NO_CIRCULO máquinas e grupos."""
    nos = sorted(nos, key=lambda no: not no.cuidado)
    if len(nos) <= MAX_NO_CIRCULO:
        return nos
    com_cuidado = sum(bool(no.cuidado) for no in nos)
    for sozinhas in range(min(com_cuidado, MAX_NO_CIRCULO), -1, -1):
        itens = nos[:sozinhas] + _grupos(nos[sozinhas:])
        if len(itens) <= MAX_NO_CIRCULO:
            return itens
    sobra = itens[MAX_NO_CIRCULO - 1 :]  # tipos demais: os menores ficam juntos
    outros = [no for item in sobra for no in (item.nos if isinstance(item, Grupo) else [item])]
    return [*itens[: MAX_NO_CIRCULO - 1], Grupo(f"{len(outros)} de outros tipos", "duvida", outros)]


def _grupos(nos):
    """Um Grupo para cada tipo, do maior para o menor. Uma máquina sozinha não vira grupo."""
    por_tipo = {}
    for no in nos:
        por_tipo.setdefault(no.tipo, []).append(no)
    ordem = sorted(por_tipo, key=lambda t: (not t, -len(por_tipo[t])))  # os sem tipo ficam no fim
    return [
        Grupo(_titulo(t, len(por_tipo[t])), _dados_do_tipo(t)[0], por_tipo[t])
        if len(por_tipo[t]) > 1
        else por_tipo[t][0]
        for t in ordem
    ]


def _titulo(tipo, n):
    """ "12 computadores Windows", "3 podem ser impressoras" ou "5 sem tipo definido"."""
    if not tipo:
        return f"{n} sem tipo definido"
    return f"{n} {'podem ser ' if tipo.startswith(TALVEZ) else ''}{_dados_do_tipo(tipo)[1]}"
