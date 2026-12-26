"""Diz o que já foi visto de cada máquina e o que falta, só pelos resultados que a pessoa mostrou."""

import ipaddress
import re
import shlex
from dataclasses import dataclass, field
from types import SimpleNamespace

import comando_nmap
import dois_scans
import enderecos
import investigacao
import mapa_rede
import por_servico
import reteste
import servicos
from comum import FERRAMENTAS, nome_oficial
from comum import bloco as novo_bloco
from motor import LINHA_CMD
from sugestoes import COMANDO
from terminal import usa_proxy

REDE, COMUNS, VERSAO, TODAS, UDP = "rede", "comuns", "versao", "todas", "udp"
NOMES = {  # na ordem em que aparecem
    REDE: "Respondeu na rede",
    COMUNS: "Portas mais comuns",
    VERSAO: "Versão dos programas",
    TODAS: "Todas as portas",
    UDP: "Portas UDP",
}
ORDEM = (COMUNS, VERSAO, TODAS, UDP)  # o que ajuda mais vem primeiro
ACOES = {
    COMUNS: "Ver as portas mais comuns",
    VERSAO: "Ver a versão dos programas",
    TODAS: "Ver todas as portas",
    UDP: "Ver as portas UDP",
}
MARCADO, SEM_COMANDO, DEMORA = "marcado por você", "não vi o comando", "demora"
NA_INTERNET = "na internet: use Montar um comando"
IMPRESSORA = range(9100, 9108)  # o -sV pula estas portas TCP: a impressora poderia imprimir o que recebe
SEM_CLAREZA = "sem resposta clara"
COMPLETA = (1 << 65536) - 2  # um bit para cada porta, de 1 a 65535
MAX_ALVOS, MAX_PORTAS = por_servico.MAX_ALVOS, por_servico.MAX_PORTAS
RELATO = re.compile(r"Nmap scan report for (.+)")
PORTA = re.compile(r"([0-9]{1,5})/(tcp|udp|sctp)\s+(\S+)")
ESCONDIDAS = re.compile(r"([0-9]{1,5}) (\S+)(?: (tcp|udp|sctp))? ports?\b")
ALVO = re.compile(r"(?:(\w+):)?(?://)?([^/:\s]+)(?::([0-9]{1,5}))?(?:/.*)?")
OLHAR = {  # serviço: ferramentas que o olham, na ordem em que aparece
    "Site": {"whatweb", "curl", "httpx"},
    "Site com TLS": {"sslscan"},
    "SMB": {"smbclient", "enum4linux", "enum4linux-ng"},
    "SNMP": {"snmpwalk"},
    "DNS": {"dig", "dnsrecon"},
    "NetBIOS": {"nbtscan"},
}
RESPOSTAS = {"open", "closed", "unfiltered"}  # estados que só existem se a máquina respondeu


@dataclass
class Passo:
    """Um dos cinco itens de uma máquina."""

    chave: str
    visto: bool = False
    detalhe: str = ""  # "3 abertas", "demora", "marcado por você"
    comando: str = ""  # só no que falta, e só se for seguro montar
    parcial: str = ""  # nas mais comuns que faltam: "só 100 portas vistas"
    portas: tuple = ()  # na versão que falta: os números das portas abertas ainda sem versão


@dataclass
class Falta:
    """O que falta em várias máquinas, com um comando só."""

    texto: str  # "Ver a versão dos programas em 3 máquinas"
    comando: str
    chave: str = ""
    enderecos: list[str] = field(default_factory=list)


@dataclass
class _Comando:
    """O que um comando prova sobre as máquinas do resultado dele."""

    existe: bool = False  # a pessoa selecionou o comando
    certo: bool = False  # deu para entender o comando inteiro
    todas: bool = False
    topo: int = 0  # quantas das TCP mais comuns: 1000, 100…
    algumas: bool = False  # testou uma parte das TCP
    udp: str = ""  # "todas" ou "as 100 mais comuns", se foram pelo menos essas
    versao: bool = False
    sem_ping: bool = False
    so_abertas: bool = False
    protocolos: int = 1  # com um só, o total que o nmap contou é dele
    alvos: list | None = None  # None quando estão em um arquivo
    fora: list = field(default_factory=list)


@dataclass
class _Visto:
    """O que os resultados provam sobre uma máquina."""

    rede: bool = False
    comuns: bool = False
    todas: bool = False
    udp: str = ""
    udp_vazio: bool = False  # olhou as UDP, mas nenhuma deu resposta clara
    parcial: str = ""  # por que as mais comuns ainda faltam
    com_versao: set = field(default_factory=set)  # portas TCP


def calcular(respostas, mapa, marcados=()):
    """{endereço: [Passo] na ordem de NOMES} das máquinas do mapa.

    respostas são os r do motor: os da investigação aberta mais o da tela. marcados são os pares
    (endereço, chave) que a pessoa marcou à mão. Este computador fica de fora.
    """
    if not mapa:
        return {}
    nos = {no.endereco: no for no in mapa.nos if not no.voce}
    provas, bloqueadas, donos = {m: _Visto() for m in nos}, set(), _donos(nos)
    for r in respostas:
        citadas, confio = set(), True
        conferir = any(b["titulo"] == por_servico.CONFERIR_ALVO for b in r["blocos"])
        for comando, sinais, (ferramenta, _, linhas) in zip(
            r["comandos"], r["sinais"], r["secoes"], strict=True
        ):
            lido = _com_sinais(_ler(comando), sinais) if confio else _Comando(existe=True)
            # um "comando" depois de um texto que o alvo escreveu, ou no meio de um scan, pode ser falso
            if conferir or ferramenta == "curl" or ("relato" in sinais and "fim" not in sinais):
                confio = False
            for escrito, nome, bloco in _maquinas(linhas):
                m = _dono(escrito, nos, donos)
                if m:
                    citadas.add(m)
                    _somar(provas[m], lido, m, nome or nos[m].nome, bloco)
            for ip in mapa_rede.vizinhas(ferramenta, linhas):
                if ip in nos:
                    citadas.add(ip)
                    provas[ip].rede = True
        if _sem_sugestao(r):
            bloqueadas |= citadas
    marcados = set(marcados)
    return {m: _passos(no, provas[m], marcados, m in bloqueadas) for m, no in nos.items()}


def avisar_cobertura(r):
    """Acrescenta a r o aviso de que o nmap só olhou as portas mais comuns, com o comando que olha todas.

    Só avisa quando há um resultado só, inteiro, e o comando dele foi entendido.
    """
    if len(r["secoes"]) != 1:
        return
    ferramenta, _, linhas = r["secoes"][0]
    lido = _com_sinais(_ler(r["comandos"][0]), r["sinais"][0])
    if ferramenta != "nmap" or not lido.certo or not lido.topo or lido.todas or not lido.protocolos:
        return
    if not any(mapa_rede.OLHOU_PORTAS.match(linha) for linha in linhas):
        return
    quantas = f"{lido.topo:,}".replace(",", ".")
    texto = f"O nmap testou só as {quantas} portas TCP mais comuns, de 65.535. Pode haver outras abertas."
    maquinas = [m for m, *_ in _maquinas(linhas)]
    comando = ""
    if len(maquinas) == 1 and not _sem_sugestao(r) and not any("-p-" in c for _, c, _ in r["proximos"]):
        ip = por_servico.ler_ip(maquinas[0])
        comando = _montar(TODAS, [ip]) if _interno(ip) else ""
    r["blocos"].append(novo_bloco("info" if comando else "dica", "Faltam portas", texto, comando=comando))


def vistos(passos):
    """Quantos dos cinco já foram vistos."""
    return sum(p.visto for p in passos)


def resumo(progresso):
    """[Falta], a mais útil primeiro. Vazia se não faltar nada ou se não der para montar comando seguro."""
    lista = []
    for chave in ORDEM:
        faltam = {m: p for m, passos in progresso.items() for p in passos if p.chave == chave and not p.visto}
        if chave == VERSAO:  # sem porta conhecida, o que falta primeiro são as portas
            faltam = {m: p for m, p in faltam.items() if p.portas}
        com_comando = [ipaddress.ip_address(m) for m, p in faltam.items() if p.comando]
        if not com_comando:
            continue
        versao = min(ip.version for ip in com_comando)  # IPv4 e IPv6 não vão no mesmo comando
        ips = sorted(ip for ip in com_comando if ip.version == versao)[:MAX_ALVOS]
        portas = sorted({n for ip in ips for n in faltam[str(ip)].portas})[:MAX_PORTAS]
        if all(comando_nmap.MAIS_COMUNS >> n & 1 for n in portas):
            portas = []  # o nmap já olha estas sem a lista
        comando = faltam[str(ips[0])].comando if len(ips) == 1 else _montar(chave, ips, portas)
        if comando:
            n, total = len(ips), len(faltam)
            onde = f"{n} das {total} máquinas" if n < total else f"{n} máquina{'s' if n > 1 else ''}"
            lista.append(Falta(f"{ACOES[chave]} em {onde}", comando, chave, [str(ip) for ip in ips]))
    return lista


# ---- Ler os resultados ----


def _com_sinais(lido, sinais):
    """O que o comando prova, depois de ver se o resultado chegou ao fim."""
    de_outra = lido.protocolos == 0  # rustscan ou masscan, que mostram as portas durante o scan
    if "parou" in sinais or ("terminou" if de_outra else "relato") not in sinais:
        lido.certo = False
    lido.versao = lido.versao and "relato" in sinais  # no rustscan, quem vê a versão é o nmap
    return lido


def _donos(nos):
    """{nome: endereço} dos nomes que são de uma máquina só."""
    nomes = {}
    for m, no in nos.items():
        if no.nome:
            nomes.setdefault(por_servico.como_nome(no.nome), []).append(m)
    return {nome: ms[0] for nome, ms in nomes.items() if len(ms) == 1}


def _dono(escrito, nos, donos):
    """O endereço no mapa da máquina escrita no resultado, ou None."""
    m = mapa_rede.endereco_unico(escrito)
    return m if m in nos else donos.get(m)


def _maquinas(linhas):
    """[(endereço, nome, linhas)] de cada máquina que o nmap apresentou."""
    achadas = []
    for linha in linhas:
        if m := RELATO.match(linha):
            escrito = investigacao.endereco_do_titulo(m[1])
            nome = m[1].split(" ")[0]
            achadas.append((escrito, nome if nome != escrito else "", [linha]))
        elif achadas:
            achadas[-1][2].append(linha)
    return achadas


def _somar(visto, lido, m, nome, bloco):
    """Acrescenta o que um resultado prova sobre uma máquina."""
    if "[host down" in bloco[0]:
        return
    portas = {(int(p[1]), p[2]): p[3] for linha in bloco if (p := PORTA.match(linha))}
    ocultas = [
        (int(n), estado, proto)
        for linha in bloco
        if linha.startswith("Not shown:")
        for n, estado, proto in ESCONDIDAS.findall(linha)
    ]
    ligada = next((linha for linha in bloco if linha.startswith("Host is up")), "")
    estados = {*portas.values(), *(estado for _, estado, _ in ocultas)}
    # com -Pn, o nmap escreve que qualquer endereço está ligado, mas só dá o tempo de quem respondeu
    sem_duvida = "latency" in ligada or (lido.certo and not lido.sem_ping) or not (estados or lido.existe)
    visto.rede = visto.rede or bool(estados & RESPOSTAS or (ligada and sem_duvida))
    if any("host timeout" in linha for linha in bloco if not linha.startswith("|")):
        return
    if not (estados or any(linha.startswith("All ") and "scanned port" in linha for linha in bloco)):
        return  # só diz que a máquina existe
    total = sum(n for n, *_ in ocultas) + len(portas)

    def contadas(protocolo):
        """Quantas portas o nmap contou neste protocolo, ou None se a conta não está no resultado."""
        dele = [n for n, _, p in ocultas if p == protocolo or (not p and lido.protocolos == 1)]
        return sum(dele) + sum(p == protocolo for _, p in portas) if dele else None

    abertas = {n for (n, proto), estado in portas.items() if proto == "tcp" and estado == "open"}
    if not lido.existe:
        so_tcp = all(proto == "tcp" for _, proto in portas)
        if so_tcp and total == 65535 and any("tcp ports" in x for x in bloco if x.startswith("Not shown:")):
            visto.todas = visto.comuns = True
        visto.parcial = visto.parcial or SEM_COMANDO
        if servicos.ja_usou_sv("\n".join(linha for linha in bloco if not linha.startswith("|"))):
            visto.com_versao |= abertas
        return
    if not lido.certo or not _inclui(lido, m, nome):
        return
    # o total que o nmap contou precisa combinar com o comando
    tcp, udp = contadas("tcp"), contadas("udp")
    if (
        lido.todas
        and (tcp or 0) < 65535
        and (tcp is not None or not (lido.so_abertas or not lido.protocolos))
    ):
        visto.parcial = "resultado incompleto"
    elif lido.todas:
        visto.todas = visto.comuns = True
    elif lido.topo >= 1000 and (tcp is None or tcp >= 1000):
        visto.comuns = True
    elif lido.topo >= 100:
        visto.parcial = f"só {lido.topo} portas vistas"
    elif lido.algumas or lido.topo:
        visto.parcial = "só algumas portas"
    if lido.udp and visto.udp != "todas" and (udp is None or udp >= 100):
        do_udp = {e for (_, proto), e in portas.items() if proto == "udp"}
        do_udp |= {e for _, e, proto in ocultas if proto == "udp" or (not proto and lido.protocolos == 1)}
        if do_udp - {"open|filtered"}:
            visto.udp = lido.udp
        else:  # sem resposta, a porta pode estar aberta ou bloqueada
            visto.udp_vazio = True
    if lido.versao:
        visto.com_versao |= abertas


def _inclui(lido, m, nome):
    """O alvo do comando inclui esta máquina?"""
    ip, nome = por_servico.ler_ip(m), por_servico.como_nome(nome)

    def dentro(lista):
        return bool(ip and dois_scans.dentro(ip, lista)) or bool(
            {nome, m} & {x for x in lista if isinstance(x, str)}
        )

    return (lido.alvos is None or dentro(lido.alvos)) and not dentro(lido.fora)


def _sem_sugestao(r):
    """O resultado pede cuidado com os comandos: passou por um proxy, ou o alvo pode ser texto do servidor?"""
    return any(
        b["titulo"] == por_servico.CONFERIR_ALVO or (b["tipo"] == "secao" and usa_proxy(b["titulo"].split()))
        for b in r["blocos"]
    )


# ---- Entender o comando ----


def _ler(texto):
    """O _Comando de uma linha. Na dúvida, certo fica False."""
    if not texto:
        return _Comando()
    m = LINHA_CMD.match(texto)
    toks = comando_nmap.separar(m[4] or "") if m else []
    corte = next((i for i, t in enumerate(toks) if re.fullmatch(r"[0-9]?(?:&?>{1,2}|<|\|)", t)), len(toks))
    resto = toks[corte:]
    toks = toks[:corte]
    # com dois comandos na mesma linha, não dá para saber de qual é o resultado
    if (
        not toks
        or any(re.search(r"[|;&<>`$]", t) for t in toks)
        or any(re.search(r"[;&]|nmap|masscan|rustscan", t) for t in resto if t not in ("&>", "&>>"))
    ):
        return _Comando(existe=True)
    nome = nome_oficial(m[3])
    if nome == "nmap":
        return _do_nmap(comando_nmap.ler(shlex.join(["nmap", *toks])))
    return _de_outra(nome, toks) if nome in ("rustscan", "masscan") else _Comando(existe=True)


def _do_nmap(c):
    """O que um comando do nmap prova."""
    lido = _Comando(existe=True, sem_ping="-Pn" in c.descoberta)
    if not c.certo or {"-iR", "--resume", "--scanflags"} & c.opcoes.keys():
        return lido
    lido.certo = True
    if not {"-iL", "--excludefile"} & c.opcoes.keys():
        lido.alvos = [dois_scans.ler_alvo(a) for a in c.alvos[: dois_scans.MAX_ALVOS]]
    lido.fora = [dois_scans.ler_alvo(a) for a in c.opcoes.get("--exclude", "").split(",") if a]
    if c.letras & (comando_nmap.ESPECIAIS | {"L"}):
        return lido  # -sA e parecidos não dizem quais portas estão abertas
    portas = comando_nmap.portas_testadas(SimpleNamespace(testadas=None), c) or {}
    _das_portas(lido, portas.get("tcp"), portas.get("udp"))
    lido.protocolos = len(portas)
    lido.versao = "V" in c.letras or "-A" in c.opcoes
    lido.so_abertas = "--open" in c.opcoes
    return lido


def _das_portas(lido, tcp, udp):
    """Preenche o que foi testado, a partir de duas comando_nmap.Portas."""
    if tcp:
        inteira = tcp.completa and not tcp.fora
        lido.todas = inteira and tcp.numeros & COMPLETA == COMPLETA
        lido.topo = tcp.topo if inteira and not tcp.numeros else 0
        lido.algumas = True
    if udp and udp.completa and not udp.fora:
        if udp.numeros & COMPLETA == COMPLETA:
            lido.udp = "todas"
        elif not udp.numeros and udp.topo >= 100:
            lido.udp = f"as {udp.topo} mais comuns"


def _de_outra(nome, toks):
    """O que um comando do rustscan ou do masscan prova."""
    lido, opcoes = _Comando(existe=True, protocolos=0), FERRAMENTAS[nome]["opcoes"]  # não contam as fechadas
    apelidos = {a: o for o, dados in opcoes.items() for a in dados.get("apelidos", [])}
    usadas, alvos, resto = {}, [], iter(toks)
    for tok in resto:
        if tok == "--" and nome == "rustscan":  # o que vem depois é para o nmap
            depois = comando_nmap.ler(shlex.join(["nmap", *resto]))
            if not depois.certo or {"-p", "--top-ports", "-F"} & depois.opcoes.keys():
                return lido
            lido.versao = "V" in depois.letras or "-A" in depois.opcoes
            break
        opcao, igual, valor = tok.partition("=")
        if re.match(r"-p[0-9TU]", tok):  # colado, como em -p1-65535
            opcao, igual, valor = "-p", "=", tok[2:]
        opcao = apelidos.get(opcao, opcao)
        if not tok.startswith("-"):
            alvos.append(tok)
        elif opcao not in opcoes:
            return lido
        else:
            tem_valor = "valor" in opcoes[opcao]
            usadas[opcao] = (valor if igual else next(resto, "")) if tem_valor else ""
    alvos += usadas.pop("-a", "").split(",")
    if {"-iL", "-c", "--readscan", "--resume", "--shard", "--excludefile", "--echo"} & usadas.keys():
        return lido
    lido.alvos = [dois_scans.ler_alvo(a) for x in alvos for a in x.split(",") if a]
    lido.fora = [
        dois_scans.ler_alvo(a) for a in (usadas.get("--exclude") or usadas.get("-x", "")).split(",") if a
    ]
    lido.certo, udp = True, "--udp" in usadas
    texto = usadas.get("-p") or usadas.get("-r") or ("1-65535" if nome == "rustscan" else "")
    topo = usadas.get("--top-ports", "1000" if "--top" in usadas else "")
    topo = int(topo) if re.fullmatch(r"[0-9]{1,5}", topo) else 0
    fora = 1 if nome == "rustscan" and "-e" in usadas else 0

    def portas(letra):
        numeros, completa = (0, True) if topo else comando_nmap.mascara(texto, letra)
        return comando_nmap.Portas(numeros, topo, fora, completa) if numeros or topo else None

    if nome == "rustscan" and udp:
        _das_portas(lido, None, portas("U"))
    else:
        _das_portas(lido, portas("T"), portas("U") if "U:" in texto else None)
    return lido


# ---- Montar a lista ----


def _passos(no, visto, marcados, bloqueada):
    """Os cinco Passo de uma máquina."""
    abertas = {int(p.partition("/")[0]) for p in no.portas if p.endswith("/tcp")}
    puladas = sorted(abertas & set(IMPRESSORA))
    com_programa = abertas - set(puladas)
    sem_versao = tuple(sorted(com_programa - visto.com_versao))
    detalhe = f"o nmap pula a {puladas[0]}, de impressora" if puladas else ""
    if not abertas:
        detalhe = "sem porta aberta" if visto.comuns else ""
    elif sem_versao:
        parte = len(sem_versao) < len(com_programa)
        detalhe = f"falta em {len(sem_versao)} de {len(com_programa)}" if parte else ""
    com_sv = not sem_versao and bool(
        com_programa or abertas & visto.com_versao or (not abertas and visto.comuns)
    )
    n = len(abertas)
    contagem = f"{n} aberta{'s' if n > 1 else ''}" if n else "nenhuma aberta"
    prontos = (
        (REDE, visto.rede, ""),
        (COMUNS, visto.comuns, contagem if visto.comuns else visto.parcial),
        (VERSAO, com_sv, detalhe),
        (TODAS, visto.todas, "" if visto.todas else DEMORA),
        (UDP, bool(visto.udp), visto.udp or (SEM_CLAREZA if visto.udp_vazio else DEMORA)),
    )
    ip = por_servico.ler_ip(no.endereco)
    interno = _interno(ip)
    passos = []
    for chave, feito, detalhe in prontos:
        p = Passo(chave, feito, detalhe)
        if not feito and (no.endereco, chave) in marcados:
            p.visto, p.detalhe = True, MARCADO
        elif not feito and chave != REDE:
            p.portas = sem_versao if chave == VERSAO else ()
            p.parcial = visto.parcial if chave == COMUNS else ""
            if ip and not interno:
                p.detalhe = NA_INTERNET
            elif ip and not bloqueada and not (chave == VERSAO and puladas and not com_programa):
                p.comando = _montar(chave, [ip], p.portas[:MAX_PORTAS])
        passos.append(p)
    return passos


def _interno(ip):
    """O endereço é deste computador ou de uma rede interna?"""
    return bool(ip) and (ip.is_loopback or any(ip in rede for rede in enderecos.INTERNAS))


# ---- Serviços abertos ----


def servicos_para_olhar(respostas, no):
    """[Passo] dos serviços abertos que outra ferramenta do Reconta sabe olhar. Fica fora dos cinco.

    chave é o nome do serviço. visto quer dizer que o resultado dessa ferramenta, nesta máquina, já apareceu.
    """
    if no.voce:
        return []
    achados = {}
    for porta, b in no.portas.items():
        for nome in _nomes_do_servico(b):
            achados.setdefault(nome, {})[porta] = b
    feitos = _ja_olhados(respostas, no)
    ip = por_servico.ler_ip(no.endereco)
    fora = bool(ip) and not _interno(ip)
    pode = bool(ip) and ip.version == 4 and not fora and not _bloqueada(respostas, no)
    passos = []
    for nome in OLHAR:
        if nome not in achados:
            continue
        portas = achados[nome]
        com_porta = nome.startswith("Site")
        faltam = [p for p in portas if (nome, p.partition("/")[0] if com_porta else "") not in feitos]
        if not com_porta and len(faltam) < len(portas):
            faltam = []
        passo = Passo(nome, not faltam)
        if faltam:
            comando = _olhar(nome, no.endereco, faltam[0], portas[faltam[0]]) if pode else ""
            passo.comando = comando if COMANDO.fullmatch(comando) else ""
            if all(por_servico.e_palpite(portas[p]) for p in faltam):
                passo.detalhe = "palpite"
            elif fora:
                passo.detalhe = NA_INTERNET
            elif nome == "DNS":
                passo.detalhe = "precisa de um domínio"
            elif com_porta and len(portas) > 1:
                passo.detalhe = f"porta {faltam[0].partition('/')[0]}"
        passos.append(passo)
    return passos


def _com_tls(b):
    nome = (b.get("nome_servico") or "").rstrip("?")
    return nome.startswith(("ssl/", "https"))


def _nomes_do_servico(b):
    """As chaves de OLHAR que servem para uma porta aberta."""
    if (b.get("nome_servico") or "").rstrip("?") == "netbios-ns":
        return ["NetBIOS"]
    nome = por_servico._familia(b)[0]
    if nome in ("Site", "Site ou proxy"):
        return ["Site", "Site com TLS"] if _com_tls(b) else ["Site"]
    return [nome] if nome in OLHAR else []


def _olhar(nome, ip, porta, b):
    """O comando que olha o serviço, igual aos que o Reconta já sugere, ou ""."""
    numero = porta.partition("/")[0]
    if nome == "Site":
        esquema, padrao = ("https", "443") if _com_tls(b) else ("http", "80")
        return f"whatweb {esquema}://{ip}" + ("" if numero == padrao else f":{numero}")
    return {
        ("Site com TLS", porta): f"sslscan {ip}:{numero}",
        ("SMB", "445/tcp"): f"smbclient -N -L //{ip}",
        ("SMB", "139/tcp"): f"smbclient -N -L //{ip}",
        ("SNMP", "161/udp"): f"snmpwalk -v2c -c public {ip} 1.3.6.1.2.1.1",
        ("NetBIOS", "137/udp"): f"nbtscan {ip}",
    }.get((nome, porta), "")


def _bloqueada(respostas, no):
    """Algum resultado com esta máquina pede cuidado com os comandos?"""
    for r in filter(_sem_sugestao, respostas):
        for ferramenta, _, linhas in r["secoes"]:
            citadas = [*(m for m, *_ in _maquinas(linhas)), *mapa_rede.vizinhas(ferramenta, linhas)]
            if any(_e_a_maquina(m, no) for m in citadas):
                return True
    return False


def _e_a_maquina(escrito, no):
    """O texto é o endereço ou o nome desta máquina?"""
    m = mapa_rede.endereco_unico(escrito)
    return m == no.endereco or bool(no.nome and m == por_servico.como_nome(no.nome))


def _ja_olhados(respostas, no):
    """{(serviço, porta)} dos resultados que são desta máquina. Só o site tem porta."""
    feitos = set()
    for r in respostas:
        for comando, (ferramenta, alvo, linhas) in zip(r.get("comandos", ()), r["secoes"], strict=False):
            nome = next((n for n, usadas in OLHAR.items() if ferramenta in usadas), "")
            texto = "\n".join(linhas)
            if not nome or reteste.SEM_RESPOSTA.search(texto) or any(x in texto for x in reteste.SEM_SMB):
                continue
            if nome == "NetBIOS":
                achou = any(_e_a_maquina(ip, no) for ip in mapa_rede.vizinhas(ferramenta, linhas))
                feitos |= {(nome, "")} if achou else set()
                continue
            if nome == "DNS":  # o servidor vem depois do @ no dig, ou do -n no dnsrecon
                servidor = re.search(r"\s@(\S+)" if ferramenta == "dig" else r"\s-n\s+(\S+)", comando)
                feitos |= {(nome, "")} if servidor and _e_a_maquina(servidor[1], no) else set()
                continue
            m = ALVO.fullmatch(alvo or "")
            if m and _e_a_maquina(m[2], no):
                padrao = "443" if m[1] == "https" or nome == "Site com TLS" else "80"
                feitos.add((nome, (m[3] or padrao) if nome.startswith("Site") else ""))
    return feitos


def _montar(chave, ips, portas=()):
    """O comando para estes endereços, todos da mesma versão do IP, ou "" se não for seguro."""
    if any(ip.is_multicast or ip.is_unspecified or (ip.version == 6 and ip.is_link_local) for ip in ips):
        return ""  # um endereço fe80 precisa do nome da placa de rede
    partes = ["sudo", "nmap"] if chave == UDP else ["nmap"]
    partes += ["-6"] if ips[0].version == 6 else []
    partes += {COMUNS: [], VERSAO: ["-sV"], TODAS: ["-p-"], UDP: ["-sU", "--top-ports", "100"]}[chave]
    partes += ["-p", ",".join(map(str, portas))] if portas else []
    alvos = [str(ip) for ip in ips]
    redes = {alvo.rpartition(".")[0] for alvo in alvos}
    if ips[0].version == 4 and len(redes) == 1:  # 192.168.56.101,102,110
        alvos = [f"{redes.pop()}.{','.join(alvo.rpartition('.')[2] for alvo in alvos)}"]
    pronto = " ".join([*partes, *alvos])
    return pronto if COMANDO.fullmatch(pronto) else ""
