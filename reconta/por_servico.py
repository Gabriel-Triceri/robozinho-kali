"""Vira o resultado de portas: em vez de cada máquina com seus serviços, cada serviço com suas máquinas."""

import ipaddress
import re
from dataclasses import dataclass, field

import enderecos
import investigacao
import servicos
from comum import BASE, carregar
from sugestoes import COMANDO
from terminal import pelo_proxy, usa_proxy

DADOS = carregar("servicos.json")
SEM_NOME, ESCONDIDO = DADOS["sem_nome"], DADOS["escondido"]
SEM_SERVICO = SEM_NOME["nome"], ESCONDIDO["nome"]  # grupos do fim da lista
FAMILIAS = {  # nome que o nmap dá: (nome para mostrar, dados da família)
    apelido: (nome, familia)
    for familia in DADOS["familias"]
    for nome, apelidos in familia["servicos"].items()
    for apelido in apelidos
}
MAX_ALVOS = MAX_PORTAS = 20  # em um comando
MAX_TEXTO = 160
RESULTADO = re.compile(r"Resultado de (?:(\S+) \([^()\s]+\)|\S+)")
NOME = re.compile(r"[A-Za-z][\w.-]{0,30}", re.A)
# depois do número: uma faixa ("3.0.1 - 3.0.5"), "or later" ou mais um pedaço da versão
VERSAO_INCERTA = re.compile(r"\s*(?:[-–]\s|or\b|to\b|\+|[xX]\b)|\.")
RPC = re.compile(r"([\d,-]{1,30}) \(RPC #\d+\)")  # versão do protocolo, e não de um programa
WINRM = {"5985/tcp", "5986/tcp", "47001/tcp"}  # o nmap vê só um HTTP do Windows
TEXTO_CORTADO = "Texto grande demais"  # aviso do motor: ele leu só o começo
CONFERIR_ALVO = "Confira o alvo antes de copiar"  # aviso do motor: o alvo pode ser texto do servidor


@dataclass
class Maquina:
    """Uma porta aberta de uma máquina."""

    endereco: str
    porta: str  # "445/tcp"
    programa: str = ""  # programa e versão, ou "" se o resultado não diz
    antiga: bool = False  # tem a menor versão entre as máquinas deste serviço, do mesmo programa
    palpite: bool = False  # o nome do serviço vem só do número da porta
    protocolo: str = ""  # "2-4", quando o -sV só diz a versão do protocolo


@dataclass
class Servico:
    """Um serviço e onde ele está aberto."""

    nome: str  # "SMB"
    texto: str = ""  # "Pastas compartilhadas"
    para_que: str = ""  # frase que explica o serviço e quem deveria alcançá-lo
    cuidado: bool = False
    maquinas: list[Maquina] = field(default_factory=list)

    @property
    def enderecos(self):
        """As máquinas, sem repetir a que tem mais de uma porta."""
        return list(dict.fromkeys(m.endereco for m in self.maquinas))


# ---- Ler o resultado ----


def ler_ip(texto):
    """O endereço como ipaddress, ou None. ::ffff:10.0.0.5 é o mesmo que 10.0.0.5."""
    try:
        ip = ipaddress.ip_address(texto)
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def como_nome(texto):
    """Nome de máquina: maiúsculas e o ponto do fim não fazem diferença."""
    return texto.lower().rstrip(".")


def ordem_porta(porta):
    """Para ordenar "80/tcp" pelo número."""
    numero, _, protocolo = porta.partition("/")
    return int(numero), protocolo


def _donos(r):
    """({como está escrito: endereço}, {endereço: nome ou ""}) das máquinas que o resultado apresenta."""
    donos, nomes, por_nome = {}, {}, {}
    for b in r["blocos"]:
        if b["tipo"] == "secao" and (m := RESULTADO.fullmatch(b["titulo"])):
            escrito = investigacao.endereco_do_titulo(b["titulo"])
            if escrito == "?":  # o arquivo não trouxe o endereço
                continue
            ip, nome = ler_ip(escrito), (m[1] or "")[:MAX_TEXTO]
            donos[escrito] = str(ip) if ip else ""
            if ip:
                nomes[str(ip)] = nome or nomes.get(str(ip), "")
                if nome:
                    por_nome.setdefault(como_nome(nome), set()).add(str(ip))
    for escrito in [x for x, endereco in donos.items() if not endereco]:  # veio só o nome
        ips = por_nome.get(como_nome(escrito), {como_nome(escrito)})
        if len(ips) == 1:
            donos[escrito] = next(iter(ips))
            nomes.setdefault(donos[escrito], "")
        else:  # o nome tem mais de um IP: não dá para saber qual destas máquinas é
            del donos[escrito]
    return donos, nomes


def nomes_das_maquinas(r):
    """{endereço: nome, ou ""} das máquinas que o resultado apresenta, mesmo sem nenhuma porta."""
    return _donos(r)[1]


def portas_por_maquina(r):
    """{endereço: {porta: bloco}}. A mesma porta em dois resultados aparece uma vez só.

    As portas que vieram sem a linha da máquina ficam em investigacao.SEM_ALVO.
    """
    donos, maquinas = _donos(r)[0], {}
    for maquina, b in investigacao.por_maquina(r):
        if b["tipo"] == "porta" and "/" in b["titulo"]:
            portas = maquinas.setdefault(donos.get(maquina, investigacao.SEM_ALVO), {})
            porta = b["titulo"].split()[0]
            portas[porta] = _melhor(portas.get(porta), b)
    return {m: dict(sorted(p.items(), key=lambda x: ordem_porta(x[0]))) for m, p in maquinas.items()}


def _melhor(antes, novo):
    """O bloco mais novo, a não ser que o antigo saiba mais e nada mostre que a porta mudou."""
    if not antes or antes["estado"] != novo["estado"] or programa(novo):
        return novo
    if e_palpite(novo) and not e_palpite(antes):
        return antes
    return antes if programa(antes) and _familia(novo)[0] == _familia(antes)[0] else novo


def ha_varias(maquinas):
    """Há duas máquinas ou mais? Portas sem dono não contam: podem ser de uma máquina que já está na lista."""
    return len(maquinas.keys() - {investigacao.SEM_ALVO}) > 1


def programa(b):
    """Programa e versão de uma porta, ou "". Um programa conhecido fica curto: Samba 4.17.12."""
    texto = b.get("servico") or ""
    if texto.rstrip("?") == (b.get("nome_servico") or "").rstrip("?"):
        return ""  # sem programa, o bloco repete o nome do serviço
    if texto.startswith("(") or RPC.fullmatch(texto):
        return ""  # só um detalhe, como "(unauthorized)" ou "2-4 (RPC #100000)"
    return " ".join(programa_conhecido(texto) or [texto])[:MAX_TEXTO]


def _parece_winrm(b):
    """É um HTTP do Windows na porta em que costuma ficar o WinRM? O nmap só diz que é http."""
    nome = (b.get("nome_servico") or "").removeprefix("ssl/")
    na_porta = nome == "http" and b["titulo"].split()[0] in WINRM
    return na_porta and b["servico"].startswith("Microsoft HTTPAPI")


def e_palpite(b):
    """O nome do serviço vem só do número da porta?"""
    return (b.get("nome_servico") or "").endswith("?") or _parece_winrm(b)


def _familia(b):
    """(nome para mostrar, dados) do serviço de uma porta. O nome vem de fora: um estranho não é usado."""
    if _parece_winrm(b):
        return FAMILIAS["wsman"]
    completo = (b.get("nome_servico") or "").rstrip("?")
    if completo in FAMILIAS:  # ssl/telnet não é igual a telnet
        return FAMILIAS[completo]
    nome = completo.removeprefix("ssl/")
    if nome == "tcpwrapped":
        return ESCONDIDO["nome"], ESCONDIDO
    if nome == "unknown" or not NOME.fullmatch(nome):
        return SEM_NOME["nome"], SEM_NOME
    return FAMILIAS.get(nome) or (nome, {})


def nome_curto(b):
    """O serviço em uma palavra, com ? se for um palpite: "site", "SMB?". Vem vazio se ele não tem nome."""
    nome, familia = _familia(b)
    if familia in (SEM_NOME, ESCONDIDO):
        return ""
    return familia.get("curto", nome) + ("?" if e_palpite(b) else "")


def numero(porta):
    """ "445" ou "161 UDP"."""
    return porta.removesuffix("/tcp").replace("/", " ").upper()


# ---- Agrupar ----


def agrupar(r):
    """[Servico] das portas abertas, os que pedem cuidado primeiro. [] se houver menos de duas máquinas."""
    maquinas = portas_por_maquina(r)
    if not ha_varias(maquinas):
        return []
    grupos = {}
    for endereco, portas in maquinas.items():
        for porta, b in portas.items() if endereco != investigacao.SEM_ALVO else ():
            if b["estado"] == "open":
                nome, familia = _familia(b)
                s = grupos.get(nome) or grupos.setdefault(nome, _novo(nome, familia, b))
                palpite = e_palpite(b) and familia is not SEM_NOME
                rpc = RPC.fullmatch(b["servico"])
                m = Maquina(endereco, porta, programa(b), palpite=palpite, protocolo=rpc[1] if rpc else "")
                s.maquinas.append(m)
    for s in grupos.values():
        _marcar_antigas(s.maquinas)
    return sorted(grupos.values(), key=_ordem)


def _novo(nome, familia, b):
    """Serviço ainda sem máquinas. O que o Reconta já explica em outro lugar vem de lá."""
    if familia is ESCONDIDO:
        texto = BASE["servicos"]["tcpwrapped"]
        caso = BASE["pouco_claros"]["tcpwrapped"]
        return Servico(nome, texto[0].upper() + texto[1:], f"{caso['texto']} {caso['passo']}")
    if familia:
        return Servico(nome, familia["texto"], familia["para_que"], familia.get("cuidado", False))
    texto = BASE["servicos"].get(b["nome_servico"].rstrip("?"), "")
    return Servico(nome, texto[:1].upper() + texto[1:])


def _ordem(s):
    """Cuidado, depois os que estão em mais máquinas, depois a porta. Os não identificados ficam no fim."""
    return (
        s.nome in SEM_SERVICO,
        not s.cuidado,
        -len(s.enderecos),
        min(ordem_porta(m.porta) for m in s.maquinas),
        s.nome,
    )


def programa_conhecido(texto):
    """(programa, versão) se o texto começa com um programa conhecido e uma versão exata, ou None."""
    for p in BASE["produtos"]:
        if m := re.match(p["padrao"], texto):
            versao = next(g for g in m.groups() if g)
            certa = len(versao) <= 30 and not VERSAO_INCERTA.match(texto, m.end())
            return (p["nome"], versao) if certa else None
    return None


def _marcar_antigas(maquinas):
    """Marca a menor versão de cada programa. Se a comparação deixar dúvida, não marca nenhuma."""
    programas = {}
    for m in maquinas:
        if achada := programa_conhecido(m.programa):
            programas.setdefault(achada[0], []).append((_numeros(achada[1]), achada[1], m))
    for versoes in programas.values():
        numeros, menor, _ = min(versoes, key=lambda v: v[0])
        outras = [(n, v) for n, v, _ in versoes if v != menor]
        # 2.4 pode ser 2.4.1 ou 2.4.62, e 9.6 pode ser o mesmo que 9.6p1
        if outras and all(n[: len(numeros)] != numeros for n, _ in outras):
            for _, versao, m in versoes:
                m.antiga = versao == menor


def _numeros(versao):
    """4.17.12 vira (4, 17, 12), e 9.6p1 vira (9, 6): o que vem depois das letras não entra."""
    return tuple(int(n) for n in re.match(r"\d+(?:\.\d+)*", versao)[0].split("."))


# ---- Comando ----


def _plano(servico):
    """(protocolo, [endereços], [portas]) do comando, ou None.

    TCP e UDP não se misturam, nem IPv4 e IPv6. Vale o primeiro grupo em que falta conhecer um programa.
    """
    if servico.nome == ESCONDIDO["nome"]:
        return None  # repetir o -sV raramente ajuda
    grupos = {}
    for m in servico.maquinas:
        ip, (porta, protocolo) = ler_ip(m.endereco), m.porta.split("/")
        porta = int(porta) if len(porta) <= 5 else 65536
        # um endereço fe80 precisa do nome da placa de rede; o proxychains inventa endereços 224
        fora = not ip or ip.is_multicast or ip.is_unspecified or (ip.version == 6 and ip.is_link_local)
        if not fora and porta <= 65535 and protocolo in ("tcp", "udp"):
            portas = grupos.setdefault((protocolo, ip.version), {}).setdefault(ip, {})
            portas[porta] = m.programa or m.protocolo  # para o RPC, o -sV não tem mais o que dizer
    for (protocolo, _), ips in sorted(grupos.items()):
        faltam = {ip for ip, portas in ips.items() if not all(portas.values())}
        if not faltam:
            continue
        escolhidos, juntas = [], set()
        for ip in sorted(ips, key=lambda ip: ip not in faltam):  # se não couberem todas, estas importam mais
            portas = juntas | set(sorted(ips[ip], key=lambda p, ip=ip: bool(ips[ip][p]))[:MAX_PORTAS])
            if len(escolhidos) < MAX_ALVOS and len(portas) <= MAX_PORTAS:
                escolhidos.append(ip)
                juntas = portas
        return protocolo, sorted(escolhidos), sorted(juntas)
    return None


def comando(servico):
    """Comando que mostra a versão deste serviço em todas as máquinas dele, ou "" se não for seguro montar."""
    plano = _plano(servico)
    if not plano:
        return ""
    protocolo, ips, portas = plano
    partes = ["nmap"] if protocolo == "tcp" else ["sudo", "nmap", "-sU"]
    if ips[0].version == 6:
        partes.append("-6")
    alvos = [str(ip) for ip in ips]
    redes = {alvo.rpartition(".")[0] for alvo in alvos}
    if ips[0].version == 4 and len(redes) == 1:  # 192.168.56.101,102,110
        alvos = [f"{redes.pop()}.{','.join(alvo.rpartition('.')[2] for alvo in alvos)}"]
    pronto = " ".join([*partes, "-sV", "-p", ",".join(map(str, portas)), *alvos])
    return pronto if COMANDO.fullmatch(pronto) else ""


def quantas_no_comando(servico):
    """Número de máquinas que entram em comando(servico)."""
    plano = _plano(servico)
    return len(plano[1]) if plano else 0


def tem_publico(servico):
    """Algum endereço de comando(servico) está fora das redes internas e da própria máquina?"""
    plano = _plano(servico)
    return any(
        not ip.is_loopback and not any(ip in rede for rede in enderecos.INTERNAS)
        for ip in (plano[1] if plano else ())
    )


def cortado(r):
    """O motor leu só o começo do texto? Se sim, pode haver mais máquinas."""
    return any(b["titulo"] == TEXTO_CORTADO for b in r["blocos"])


def comando_do_resultado(r, servico):
    """O mesmo que comando, com os cuidados que o motor toma nas sugestões deste resultado."""
    if any(b["titulo"] == CONFERIR_ALVO for b in r["blocos"]):
        return ""
    pronto = comando(servico)
    if r["secoes"] and all(servicos.ja_usou_sv("\n".join(linhas)) for _, _, linhas in r["secoes"]):
        pronto = pronto.replace(" -sV ", " -sV --version-all ")  # repetir igual não mudaria a resposta
    digitados = [
        b["titulo"] for b in r["blocos"] if b["tipo"] == "secao" and not RESULTADO.match(b["titulo"])
    ]
    if pronto and any(usa_proxy(c.split()) for c in digitados):
        # o UDP não passa pelo proxy: sairia direto da máquina da pessoa
        return "" if pronto.startswith("sudo ") else pelo_proxy(pronto)
    return pronto
