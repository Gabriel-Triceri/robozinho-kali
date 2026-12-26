"""Compara dois scans salvos do nmap: máquinas novas, portas que abriram ou fecharam e versões trocadas.

Tudo é lido no computador da pessoa e fica só na memória. O que não dá para provar vira "incerta": uma porta
que não aparece só fechou se foi testada de novo, e uma máquina só sumiu se foi procurada do mesmo jeito. Se
o comando gravado no arquivo não foi entendido inteiro, só vale o que o resultado mostra com todas as letras.
"""

import dataclasses
import datetime
import functools
import ipaddress
import re
from pathlib import Path

import comando_nmap
import comparar as anterior
import falhas
import leitor_portas
import pagina
import scan_salvo
import segredos
from nmap import LINHA_PORTA, RAZAO, achar_versoes
from sugestoes import COMANDO

NOVA, ABRIU, FECHOU, VERSAO, SUMIU, INCERTA = "nova", "abriu", "fechou", "versao", "sumiu", "incerta"
ORDEM = (NOVA, ABRIU, SUMIU, FECHOU, VERSAO, INCERTA)  # o que merece atenção vem primeiro
NOMES = dict(zip(ORDEM, ("nova", "abriu", "sumiu", "fechou", "versão", "incerta"), strict=True))


@dataclasses.dataclass
class Maquina:
    """Uma máquina ligada. portas = {"80/tcp": (estado, serviço, programa)}, só com as que o scan mostra."""

    endereco: str
    nome: str = ""
    portas: dict = dataclasses.field(default_factory=dict)
    # {protocolo ou "": {estado: quantas}}, da linha "Not shown". None quando não se sabe
    ocultas: dict | None = None
    mac: str = ""  # vazio no -oG, que não grava o endereço físico


@dataclasses.dataclass
class Scan:
    """Um arquivo salvo já lido."""

    arquivo: str  # só o nome, sem a pasta
    data: datetime.datetime | None
    comando: str  # como foi gravado no arquivo, ou "" se não estiver lá
    maquinas: dict  # {endereço: Maquina}, só as ligadas
    testadas: dict | None = None  # {protocolo: "1-100,443"}, quando o arquivo traz a lista
    terminou: bool = True


@dataclasses.dataclass(frozen=True)
class Mudanca:
    """Uma diferença. antes e depois são textos curtos e podem ser vazios."""

    tipo: str
    maquina: str
    texto: str  # frase curta para a lista: "Porta 3306, do MySQL"
    porta: str = ""  # "3306/tcp"; vazio quando a mudança é da máquina inteira
    antes: str = ""
    depois: str = ""


@dataclasses.dataclass
class Comparacao:
    """O resultado, com os dois scans na ordem certa."""

    antes: Scan
    depois: Scan
    mudancas: list  # de Mudanca, por ORDEM, depois por endereço e porta
    # frases sobre as diferenças no jeito de fazer os scans. Mesmo vazia, pode haver mudanças incertas
    avisos: list
    refazer: str = ""  # comando para repetir igual ao primeiro, ou "" se não for seguro sugerir


FORA, SEM_RESPOSTA = "não testada", "sem resposta"
MAX_ALVOS = 200  # alvos em um comando. Acima disso, não é de uma pessoa
MAX_REDE, MAX_PUBLICOS = 65536, 256  # endereços que refazer aceita: uma rede /16 interna ou /24 da internet
MAX_NOME, MAX_PROGRAMA = 100, 160
PORTA = re.compile(r"\b[0-9]{1,5}/(?:tcp|udp)\b")
ALVO = re.compile(r"^Nmap scan report for (?:(\S+) \(([^()\s]+)\)|(\S+))$")
OCULTAS = re.compile(r"(\d{1,6}) ([a-z|]{4,20})(?: (tcp|udp|sctp))? ports?\b")
TODAS = re.compile(r"(open\|filtered|closed\|filtered|unfiltered|closed|filtered)(?: \((\d{1,6})\))?")
SERVICOS = {  # serviço: (o que liga o nome à palavra "porta", nome)
    "ftp": ("do", "FTP"),
    "ssh": ("do", "SSH"),
    "telnet": ("do", "Telnet"),
    "smtp": ("do", "SMTP"),
    "domain": ("do", "DNS"),
    "http": ("de", "site"),
    "https": ("de", "site com HTTPS"),
    "http-proxy": ("de", "site ou proxy"),
    "netbios-ssn": ("do", "SMB"),
    "microsoft-ds": ("do", "SMB"),
    "mysql": ("do", "MySQL"),
    "ms-sql-s": ("do", "SQL Server"),
    "postgresql": ("do", "PostgreSQL"),
    "oracle-tns": ("do", "Oracle"),
    "mongod": ("do", "MongoDB"),
    "mongodb": ("do", "MongoDB"),
    "redis": ("do", "Redis"),
    "ms-wbt-server": ("do", "RDP"),
    "vnc": ("do", "VNC"),
    "snmp": ("do", "SNMP"),
    "ldap": ("do", "LDAP"),
    "nfs": ("do", "NFS"),
}
DICAS = (  # (nomes de SERVICOS, o que dizer quando a porta abre)
    (
        ("MySQL", "SQL Server", "PostgreSQL", "Oracle", "MongoDB", "Redis"),
        "Alguém instalou um banco de dados aqui? Se ele só é usado na própria máquina, não precisa ficar"
        " aberto para a rede.",
    ),
    (
        ("RDP", "VNC", "SSH"),
        "Este serviço permite controlar a máquina de longe. Deixe aberto só para quem precisa.",
    ),
    (
        ("Telnet", "FTP"),
        "É um protocolo antigo, sem criptografia. Quem estiver na mesma rede pode ler o que passa por ele,"
        " até senhas. Prefira SSH ou SFTP.",
    ),
    (
        ("SMB",),
        "O SMB compartilha arquivos. Confira o que está compartilhado e não deixe aberto para a internet.",
    ),
)
QUEM_ABRIU = (
    "Quem abriu esta porta? Se o serviço só é usado na própria máquina, não precisa ficar aberto para a rede."
)


COMECOS = re.compile(r"^# Nmap \S+ scan initiated |^Starting Nmap |<nmaprun\s", re.M)
FINS = re.compile(r"^(?:# )?Nmap done\b", re.M)
MAC = re.compile(r"MAC Address: ((?:[0-9A-F]{2}:){5}[0-9A-F]{2})\b", re.I)


# ---------------------------------------------------------------- ler o arquivo


@functools.lru_cache(maxsize=20_000)
def _limpo(texto, maximo):
    """Texto do arquivo em uma linha, sem segredos nem letras invisíveis."""
    texto = " ".join(segredos.esconder(texto)[0].split())
    return "".join(c for c in texto if c.isprintable())[:maximo]


def _endereco(texto):
    """O IP escrito sempre do mesmo jeito, ou None."""
    try:
        return str(ipaddress.ip_address(texto.partition("%")[0]))
    except ValueError:
        return None


def abrir(caminho):
    """Scan de um arquivo .xml, .nmap ou .gnmap. Lança scan_salvo.FalhaArquivo com o motivo se não der."""
    bruto = scan_salvo.ler(caminho)
    if pagina.parece(bruto) or leitor_portas.detectar(bruto):
        raise scan_salvo.FalhaArquivo("Só dá para comparar scans do nmap (.xml, .nmap ou .gnmap).")
    texto = scan_salvo.converter(bruto)
    if not re.search(r"^(?:Starting Nmap |Nmap scan report for )", texto, re.M):
        raise scan_salvo.FalhaArquivo("Não achei o resultado de um scan do nmap neste arquivo.")
    sem_notas = scan_salvo.sem_comentarios(bruto)
    comecos = COMECOS.findall(sem_notas)
    if "<nmaprun" in sem_notas:  # o Zenmap guarda também a saída da tela dentro do XML
        comecos = [c for c in comecos if c.startswith("<")]
    if max(len(comecos), len(FINS.findall(sem_notas))) > 1:
        raise scan_salvo.FalhaArquivo("Este arquivo tem mais de um scan. Use um arquivo para cada scan.")
    data, comando, testadas = scan_salvo.origem(bruto)
    comando = (
        _limpo(comando_nmap.sem_senhas(comando), comando_nmap.MAX_COMANDO)
        if len(comando) <= comando_nmap.MAX_COMANDO
        else ""
    )
    if "L" in comando_nmap.ler(comando).letras:
        raise scan_salvo.FalhaArquivo("Este scan só listou endereços (-sL), sem ver quais estão ligados.")
    terminou = bool(re.search(r"^Nmap done: ", texto, re.M)) and 'exit="error"' not in bruto[-2000:]
    if not terminou and not bruto.endswith("\n"):
        texto = texto.rpartition("\n")[0]  # a última linha pode estar pela metade
    maquinas, ultima = _maquinas(texto, varios=len(testadas or ()) > 1)
    if not terminou and ultima:
        ultima.ocultas = {}  # pode faltar uma parte das portas desta máquina
    nome = _limpo(Path(caminho).name, MAX_NOME)
    scan = Scan(nome, data or _data_da_tela(bruto), comando, maquinas, testadas, terminou)
    if scan_salvo.LINHA_G.search(bruto):
        _conferir_ocultas(scan)
    return scan


def _data_da_tela(texto):
    """Data da linha "Starting Nmap", de um resultado copiado da tela para um arquivo."""
    try:
        return datetime.datetime.fromisoformat(anterior.INICIO.search(texto)[1])
    except (TypeError, ValueError):  # sem a linha, ou com uma data que não existe
        return None


def _maquinas(texto, varios):
    """({endereço: Maquina}, a última do arquivo). varios: o scan testou mais de um protocolo."""
    maquinas, ligadas, atual = {}, set(), None
    for linha in texto.split("\n"):
        linha = linha.strip()
        if linha.startswith("Nmap scan report for "):
            m = ALVO.match(linha)  # uma máquina desligada tem [host down] no fim e não entra
            ip = _endereco(m[2] or m[3]) if m else None
            atual = maquinas.setdefault(ip, Maquina(ip, ocultas={})) if ip else None
            if atual and m[1] and not atual.nome:
                atual.nome = _limpo(m[1], MAX_NOME)
        elif not atual:
            continue
        elif linha[:1].isdigit() and (m := LINHA_PORTA.match(linha)):
            porta, proto, estado, servico, programa = m.groups()
            if len(porta) > 5 or int(porta) > 65535:
                continue
            programa = _limpo(RAZAO.sub("", programa or ""), MAX_PROGRAMA)
            atual.portas[f"{int(porta)}/{proto}"] = (estado, _limpo(servico or "", MAX_NOME), programa)
            ligadas.add(atual.endereco)
        elif linha.startswith("Host is up"):
            ligadas.add(atual.endereco)
        elif m := MAC.match(linha):
            atual.mac = m[1].upper()
        elif linha.startswith("Not shown: "):
            for n, estado, proto in OCULTAS.findall(linha):
                # com dois protocolos, o XML convertido só guarda o nome do primeiro
                estados = atual.ocultas.setdefault("" if varios else proto, {})
                estados[estado] = estados.get(estado, 0) + int(n)
        elif linha.startswith("All ") and " scanned ports on " in linha:  # como o nmap antigo escrevia
            for estado, n in TODAS.findall(linha.rpartition(" are ")[2]):
                atual.ocultas.setdefault("", {})[estado] = int(n or 0)
    return {ip: m for ip, m in maquinas.items() if ip in ligadas}, atual


def _conferir_ocultas(scan):
    """O -oG só conta um dos estados escondidos. Se a conta não fecha, pode haver fechadas e filtradas."""
    portas = comando_nmap.portas_testadas(scan, comando_nmap.ler(scan.comando))
    total = sum(p.quantas for p in portas.values()) if portas else None
    for m in scan.maquinas.values():
        for estados in m.ocultas.values():
            if sum(estados.values()) + len(m.portas) != total:
                estados.setdefault("closed", 0)
                estados.setdefault("filtered", 0)


# ---------------------------------------------------------------- quais endereços o comando olhou


def ler_alvo(texto):
    """Um alvo pronto para comparar: faixa IPv4, rede IPv6 ou nome."""
    return comando_nmap.faixa(texto) or comando_nmap.rede6(texto) or texto.lower().rstrip(".")


def dentro(ip, alvos):
    """O endereço está em um destes alvos? Nomes não contam."""
    if ip.version == 6:
        return any(isinstance(a, ipaddress.IPv6Network) and ip in a for a in alvos)
    return any(isinstance(a, tuple) and all(a[i] >> n & 1 for i, n in enumerate(ip.packed)) for a in alvos)


class Lado:
    """Um dos dois scans, com o que o comando dele permite concluir."""

    def __init__(self, scan, nome):
        self.scan, self.nome = scan, nome  # nome é "primeiro" ou "segundo"
        self.outro = None  # o outro Lado, que comparar preenche
        self.comando = c = comando_nmap.ler(scan.comando)
        self.portas = comando_nmap.portas_testadas(scan, c)
        self.so_abertas, self.sem_ping = "--open" in c.opcoes, "-Pn" in c.descoberta
        mostra = any(p[2] for m in scan.maquinas.values() for p in m.portas.values())
        # -sA, -sN e parecidos dão outras respostas para a mesma porta
        self.jeito = c.letras & comando_nmap.ESPECIAIS, c.opcoes.get("--scanflags", "")
        self.versoes = "V" in c.letras or "-A" in c.opcoes or (mostra and not c.certo)
        self.enderecos = {m.nome.lower(): ip for ip, m in scan.maquinas.items() if m.nome}
        fora = [x for x in c.opcoes.get("--exclude", "").split(",") if x]
        self.conhece_alvos = (
            c.certo
            and 0 < len(c.alvos) <= MAX_ALVOS
            and len(fora) <= MAX_ALVOS
            and not {"-iL", "-iR", "--excludefile", "--resume"} & c.opcoes.keys()
        )
        self.alvos = [ler_alvo(a) for a in c.alvos] if self.conhece_alvos else []
        self.fora = [ler_alvo(a) for a in fora] if self.conhece_alvos else []

    def olhou(self, maquina):
        """True se o scan olhou este endereço, False se não olhou e None se não dá para saber."""
        if not self.conhece_alvos:
            return None
        ip, nome = ipaddress.ip_address(maquina.endereco), maquina.nome.lower()
        if dentro(ip, self.fora) or (nome and nome in self.fora):
            return False
        # um nome tirado do scan pode ser desta máquina, se nenhum dos arquivos diz de quem ele é
        sabidos = {*self.outro.enderecos, *(a for a in self.outro.fora if isinstance(a, str))}
        perdido = any(isinstance(a, str) and a not in sabidos for a in self.fora)
        nomes = [a for a in self.alvos if isinstance(a, str)]
        if dentro(ip, self.alvos) or ("localhost" in nomes and ip.is_loopback):
            return None if perdido else True
        if nome in nomes:  # se o nome já aponta para outra máquina, este endereço não foi olhado
            mesma = self.enderecos.get(nome, maquina.endereco) == maquina.endereco
            return None if mesma and perdido else mesma
        return None if any(n not in self.enderecos for n in nomes) else False

    def onde(self):
        """Os alvos, com cada nome trocado pelo endereço que ele tinha, para comparar com o outro scan."""
        trocados = {
            ler_alvo(self.enderecos[a]) if isinstance(a, str) and a in self.enderecos else a
            for a in self.alvos
        }
        return trocados, set(self.fora)

    def testou(self, porta):
        """True se o scan testou a porta, False se não testou e None se não dá para saber.

        A porta sempre aparece em um dos dois scans.
        """
        if self.portas is None:
            return None
        numero, _, proto = porta.partition("/")
        numero, p = int(numero), self.portas.get(proto)
        if p is None or p.fora >> numero & 1:
            return False
        if p.numeros or not p.topo:
            if p.numeros >> numero & 1:
                return True
            if p.completa:
                return False
            return True if self.mesma_lista(self.outro) else None  # com nomes, vale o que o outro testou
        do_outro = (self.outro.portas or {}).get(proto)
        if do_outro and 0 < do_outro.topo <= p.topo:  # as 100 mais comuns estão entre as 1.000
            return True
        if p.topo >= 65535 or (proto == "tcp" and p.topo >= 100 and comando_nmap.MAIS_COMUNS >> numero & 1):
            return True
        return None

    def mesma_lista(self, outro):
        """Os dois comandos escolhem as portas com o mesmo texto, como em -p ssh,http?"""
        a, d = self.comando.opcoes, outro.comando.opcoes
        return bool(a.get("-p")) and all(
            a.get(x) == d.get(x) for x in ("-p", "--top-ports", "--exclude-ports")
        )

    def situacao(self, maquina, porta):
        """Estados possíveis da porta: {"open"}, {"closed", "filtered"}… Vazio se não dá para saber."""
        if porta in maquina.portas:
            return {maquina.portas[porta][0]}
        if maquina.ocultas is None:
            return {"closed", "filtered"} if self.testou(porta) else set()
        proto = porta.partition("/")[2]
        # sem nenhuma porta escondida, a que não aparece não foi testada
        estados = maquina.ocultas.get(proto) or maquina.ocultas.get("") or {}
        todas = sum(estados.values()) + sum(p.endswith("/" + proto) for p in maquina.portas) >= 65535
        return set(estados) if estados and (todas or self.testou(porta)) else set()

    def calada(self, maquina):
        """A máquina não deu nenhuma resposta? Com -Pn, o nmap mostra todo endereço como ligado."""
        if not self.sem_ping or maquina.ocultas is None:
            return False
        estados = {p[0] for p in maquina.portas.values()}.union(*maquina.ocultas.values())
        return not estados & {"open", "closed", "unfiltered"}

    def duvida(self, maquina):
        """Por que não dá para afirmar que a máquina estava sem resposta neste scan, ou ""."""
        olhou = self.olhou(maquina)
        if olhou is False:
            return f"ficou fora do {self.nome} scan"
        if not self.scan.terminou:
            return f"o {self.nome} scan não terminou"
        if olhou is None:
            return f"não sei se o {self.nome} scan olhou este endereço"
        if self.so_abertas:
            return f"o {self.nome} scan só mostra máquinas com porta aberta (--open)"
        if not self.outro.comando.certo:
            return f"não sei como o {self.outro.nome} scan foi feito"
        if self.comando.descoberta != self.outro.comando.descoberta:
            return "os dois scans não procuraram máquinas do mesmo jeito"
        return ""


# ---------------------------------------------------------------- comparar


def comparar(um, outro):
    """Comparacao dos dois Scan. Põe o mais antigo como antes; sem data nos dois, vale a ordem recebida.

    Só interessam as portas abertas em um dos scans. Uma porta aberta que parou de responder tem o tipo
    FECHOU, com depois = "sem resposta": a mudança é certa, mas o serviço pode continuar ligado.
    """
    if um.data and outro.data and um.data > outro.data:
        um, outro = outro, um
    antes, depois = Lado(um, "primeiro"), Lado(outro, "segundo")
    antes.outro, depois.outro = depois, antes
    mudancas = []
    for ip in um.maquinas.keys() | outro.maquinas.keys():
        a, d = um.maquinas.get(ip), outro.maquinas.get(ip)
        if a and d:
            das_portas = list(_das_portas(antes, depois, a, d))
            mudancas += das_portas or _so_uma_resposta(antes, depois, a, d)
            if a.mac and d.mac and a.mac != d.mac:
                mudancas.append(Mudanca(INCERTA, ip, OUTRO_APARELHO, "", a.mac, d.mac))
        elif a and not antes.calada(a):
            mudancas.append(_sumiu(antes, depois, a))
        elif d and not depois.calada(d):
            mudancas.append(_nova(antes, depois, d))
    mudancas.sort(key=lambda m: (ORDEM.index(m.tipo), _ordem_ip(m.maquina), _ordem_porta(m.porta)))
    return Comparacao(um, outro, mudancas, _avisos(antes, depois), _refazer(um))


OUTRO_APARELHO = "Pode ser outro aparelho com o mesmo endereço"


def _so_uma_resposta(antes, depois, a, d):
    """Mudança de uma máquina que, com -Pn, só respondeu em um dos scans e não tinha porta aberta."""
    if antes.calada(a) == depois.calada(d):
        return []
    if depois.calada(d):
        texto = "Não respondeu no segundo scan. Pode estar desligada ou bloqueada"
        return [Mudanca(INCERTA, a.endereco, texto, "", "respondia", SEM_RESPOSTA)]
    texto = "Só respondeu no segundo scan. Pode ser nova ou estar bloqueada antes"
    return [Mudanca(INCERTA, a.endereco, texto, "", SEM_RESPOSTA, "responde")]


def _ordem_ip(ip):
    ip = ipaddress.ip_address(ip)
    return ip.version, int(ip)


def _ordem_porta(porta):
    numero, _, proto = porta.partition("/")
    return int(numero or 0), proto


def _servico(servico):
    """(ligação, nome) do serviço, ou ("", "") se ele não tem um nome que ajude."""
    nome = servico.rstrip("?")
    nome = "https" if nome == "ssl/http" else nome.removeprefix("ssl/")
    if nome in ("", "unknown", "tcpwrapped") or not re.fullmatch(r"[A-Za-z][\w.-]{0,30}", nome, re.A):
        return "", ""
    return SERVICOS.get(nome, ("do", nome))


def _numero(porta):
    """ "3306" ou "161 UDP"."""
    return porta.removesuffix("/tcp").replace("/", " ").upper()


def _porta(porta, servico):
    """ "Porta 3306, do MySQL" ou "Porta 161 UDP, do SNMP"."""
    ligacao, nome = _servico(servico)
    return f"Porta {_numero(porta)}" + (f", {ligacao} {nome}" if nome else "")


def _abertas(maquina):
    """Portas abertas da máquina, em ordem."""
    return sorted((p for p, dados in maquina.portas.items() if dados[0] == "open"), key=_ordem_porta)


def _lista_de_portas(maquina, maximo=8):
    """ "22/tcp SSH, 445/tcp SMB", ou "ligada" se nenhuma porta aberta apareceu."""
    portas = _abertas(maquina)
    textos = [f"{p} {_servico(maquina.portas[p][1])[1]}".strip() for p in portas[:maximo]]
    sobra = f" e mais {len(portas) - maximo}" if len(portas) > maximo else ""
    return ", ".join(textos) + sobra or "ligada"


def _nova(antes, depois, maquina):
    onde, lista = maquina.endereco, _lista_de_portas(maquina)
    if motivo := antes.duvida(maquina):
        era = FORA if antes.olhou(maquina) is False else "não apareceu"
        return Mudanca(INCERTA, onde, f"Só aparece agora: {motivo}", "", era, lista)
    numeros = [_numero(p) for p in _abertas(maquina)]
    texto = "Máquina nova"
    if len(numeros) == 1:
        texto += f", com a porta {numeros[0]} aberta"
    elif len(numeros) > 4:
        texto += f", com {len(numeros)} portas abertas"
    elif numeros:
        texto += f", com as portas {', '.join(numeros[:-1])} e {numeros[-1]} abertas"
    return Mudanca(NOVA, onde, texto, "", "não apareceu", lista)


def _sumiu(antes, depois, maquina):
    onde, lista = maquina.endereco, _lista_de_portas(maquina)
    if motivo := depois.duvida(maquina):
        agora = FORA if depois.olhou(maquina) is False else "não apareceu"
        return Mudanca(INCERTA, onde, f"Não aparece agora: {motivo}", "", lista, agora)
    texto = "Não respondeu. Pode estar desligada, bloqueada ou com outro endereço"
    return Mudanca(SUMIU, onde, texto, "", lista, "não respondeu")


def _das_portas(antes, depois, a, d):
    """Mudanças de uma máquina que está nos dois scans."""
    for porta in a.portas.keys() | d.portas.keys():
        era, agora = antes.situacao(a, porta), depois.situacao(d, porta)
        abriu, estava_aberta = agora == {"open"}, era == {"open"}
        dados_a, dados_d = a.portas.get(porta, ("", "", "")), d.portas.get(porta, ("", "", ""))
        if abriu and estava_aberta:
            if antes.versoes and depois.versoes and (m := _programa(a.endereco, porta, dados_a, dados_d)):
                yield m
        elif abriu:
            tipo, texto, estado = _uma_porta(ABRIU, _porta(porta, dados_d[1]), era, antes, porta)
            yield Mudanca(tipo, a.endereco, texto, porta, estado, dados_d[2] or "aberta")
        elif estava_aberta:
            tipo, texto, estado = _uma_porta(FECHOU, _porta(porta, dados_a[1]), agora, depois, porta)
            yield Mudanca(tipo, a.endereco, texto, porta, dados_a[2] or "aberta", estado)


def _uma_porta(tipo, nome, estados, lado, porta):
    """(tipo, texto, estado) de uma porta aberta só em um scan. estados e lado são do outro scan.

    A mudança só é certa se esse outro scan testou a porta e o nmap soube dizer a situação dela.
    """
    if not estados:
        motivo = "ficou fora" if lado.testou(porta) is False else "pode ter ficado fora"
        return INCERTA, f"{nome}, {motivo} do {lado.nome} scan", FORA
    if lado.jeito != lado.outro.jeito:
        return INCERTA, f"{nome}, testada de outro jeito no {lado.nome} scan", "sem certeza"
    if not estados <= {"closed", "filtered"}:  # open|filtered e parecidos
        return INCERTA, f"{nome}, sem resposta clara no {lado.nome} scan", "sem certeza"
    situacoes = (("closed", "fechada"), ("filtered", SEM_RESPOSTA))
    estado = " ou ".join(texto for e, texto in situacoes if e in estados)
    parou = tipo == FECHOU and estado == SEM_RESPOSTA
    return tipo, f"{nome}, {SEM_RESPOSTA} agora" if parou else nome, estado


def _programa(ip, porta, dados_a, dados_d):
    """Mudança em uma porta aberta nos dois scans, que procuraram versões, ou None."""
    (_, servico_a, antes), (_, servico_d, depois) = dados_a, dados_d
    nomes = [_servico(x)[1] for x in (servico_a, servico_d)]
    # tcpwrapped, unknown e o nome com ? são palpites do nmap
    firmes = all(nomes) and "?" not in servico_a + servico_d
    if firmes and nomes[0] != nomes[1]:
        if antes and depois and antes != depois:
            return _versao(ip, porta, servico_d, antes, depois)
        valores_ = nomes if antes == depois else (antes or nomes[0], depois or nomes[1])
        texto = f"Porta {_numero(porta)}, era {nomes[0]} e agora é {nomes[1]}"
        return Mudanca(VERSAO, ip, texto, porta, *valores_)
    menor, maior = sorted((antes, depois), key=len)
    if menor and not maior.startswith(menor + " "):  # "nginx" e "nginx 1.18.0" podem ser o mesmo programa
        return _versao(ip, porta, servico_d, antes, depois) if antes != depois else None
    if maior or servico_a.rstrip("?") != servico_d.rstrip("?"):
        texto = f"{_porta(porta, servico_d)}, sem saber se o programa mudou"
        vazio = "não identificado"
        return Mudanca(INCERTA, ip, texto, porta, antes or nomes[0] or vazio, depois or nomes[1] or vazio)
    return None


def _versao(ip, porta, servico, antes, depois):
    """Mudança de programa. Quando dá, mostra só o nome e o número: Apache 2.4.49."""
    a, d = achar_versoes(antes), achar_versoes(depois)
    if a and d and a[0]["nome"] == d[0]["nome"] and a[0]["versao"] != d[0]["versao"]:
        curtos = [f"{v[0]['nome']} {v[0]['versao']}" for v in (a, d)]
        texto = f"Porta {_numero(porta)}, {curtos[0]} virou {d[0]['versao']}"
        if all(achar_versoes(c) for c in curtos):  # explicar precisa reconhecer o nome curto
            antes, depois = curtos
    else:
        texto = f"{_porta(porta, servico)}, com outro programa ou versão"
    return Mudanca(VERSAO, ip, texto, porta, antes, depois)


# ---------------------------------------------------------------- por que os scans são diferentes


def _milhar(n):
    return f"{n:,}".replace(",", ".")


def _avisos(antes, depois):
    """Uma frase curta para cada motivo de desconfiar da comparação."""
    lados, avisos = (antes, depois), []
    sem_comando = [x.nome for x in lados if not x.scan.comando]
    if sem_comando:
        verbo = "diz" if len(sem_comando) == 1 else "dizem"
        avisos.append(
            f"O {' e o '.join(sem_comando)} arquivo não {verbo} qual comando foi usado."
            " O que não aparece pode só não ter sido testado."
        )
    confusos = [x.nome for x in lados if x.scan.comando and not x.comando.certo]
    if confusos:
        avisos.append(
            f"Não entendi todo o comando do {' e do '.join(confusos)} scan."
            " O que não aparece pode só não ter sido testado."
        )
    parados = [x.nome for x in lados if not x.scan.terminou]
    if parados:
        verbo = "terminou" if len(parados) == 1 else "terminaram"
        avisos.append(
            f"O {' e o '.join(parados)} scan não {verbo}. O que falta pode só não ter sido testado."
        )
    if antes.portas is not None and depois.portas is not None:
        tipos = [_tipo(x) for x in lados]
        if tipos[0] != tipos[1]:
            avisos.append(f"O primeiro {tipos[0]}. O segundo {tipos[1]}.")
        elif not _mesmas_portas(antes.portas, depois.portas) and not antes.mesma_lista(depois):
            avisos.append(_portas_diferentes(antes.portas, depois.portas))
    certos = antes.comando.certo and depois.comando.certo
    if certos and antes.comando.descoberta != depois.comando.descoberta:
        avisos.append("Os dois scans não procuraram as máquinas ligadas do mesmo jeito.")
    if frase := _alvos_diferentes(antes, depois):
        avisos.append(frase)
    if antes.versoes != depois.versoes and antes.portas != {} and depois.portas != {}:
        nome = antes.nome if antes.versoes else depois.nome
        avisos.append(f"Só o {nome} scan procurou versões. Não comparei versões.")
    if not (antes.scan.data and depois.scan.data):
        avisos.append("Falta a data em um arquivo. Confira se o mais antigo é o primeiro.")
    return avisos


def _tipo(lado):
    """O que o scan fez, em poucas palavras."""
    if not lado.portas:
        return "não testou portas"
    protos = " e ".join(sorted(p.upper() for p in lado.portas))
    especiais = " ".join(f"-s{x}" for x in sorted(lado.comando.letras & comando_nmap.ESPECIAIS))
    return f"testou portas {protos}" + (f" com {especiais}" if especiais else "")


def _mesmas_portas(a, d):
    """Os dois scans testaram as mesmas portas?"""

    def iguais(x, y):
        if x.fora == y.fora and x.topo == y.topo > 0:
            return True
        return x.numeros == y.numeros != 0 and x.completa == y.completa

    return a.keys() == d.keys() and all(iguais(a[p], d[p]) for p in a)


def _portas_diferentes(a, d):
    fim = "Uma porta que não aparece pode só não ter sido testada."
    n, m = (sum(p.quantas for p in x.values()) for x in (a, d))
    if not n or not m or n == m:
        return f"Os dois scans não testaram as mesmas portas. {fim}"
    textos = [f"{_milhar(x)} porta{'s' if x > 1 else ''}" for x in (n, m)]
    return f"O primeiro testou {textos[0]}. O segundo testou {'só ' if m < n else ''}{textos[1]}. {fim}"


def _alvos_diferentes(antes, depois):
    """Aviso se os scans não olharam os mesmos endereços, ou ""."""
    if not (antes.comando.certo and depois.comando.certo):
        return ""  # já há um aviso sobre a falta do comando
    if not (antes.conhece_alvos and depois.conhece_alvos):
        return "Um dos comandos não mostra todos os alvos. Não sei quais endereços ele olhou."
    if antes.onde() == depois.onde():
        return ""
    if set(antes.alvos) != set(depois.alvos):
        textos = [", ".join(x.comando.alvos) for x in (antes, depois)]
        textos = [t[:60] + "…" if len(t) > 60 else t for t in textos]
        return f"O primeiro olhou {textos[0]}. O segundo olhou {textos[1]}."
    if set(antes.fora) != set(depois.fora):
        return "Os dois scans não deixaram de fora os mesmos endereços."
    nomes = [a for a in antes.alvos if a in antes.enderecos and a in depois.enderecos]
    if any(antes.enderecos[n] != depois.enderecos[n] for n in nomes):
        return "Um nome usado como alvo agora aponta para outro endereço."
    return ""  # o nome só não respondeu em um dos scans


# ---------------------------------------------------------------- comandos seguros de copiar

SEM_EFEITO = set(  # só mudam o arquivo gravado, a tela ou a permissão
    "-oN -oX -oG -oS -oA -oH -oM -d --stylesheet --append-output --no-stylesheet --webxml --noninteractive"
    " --privileged --unprivileged --stats-every".split()
)
PERMITIDAS = {  # opções que só mudam o que é testado ou mostrado, com os valores aceitos
    **dict.fromkeys(("-F", "-A", "-n", "-R", "-6", "-r", "-O"), ""),
    **dict.fromkeys(("--open", "--reason", "--version-all", "--version-light", "--osscan-guess"), ""),
    "-s": r"[STUVCn]+",
    "-P": r"[n0NDEPMR]|[SAU][0-9,-]*",
    "-v": r"v*|[0-9]",
    "-p": r"[TU0-9:,-]+",
    "-T": r"[0-5]|[A-Za-z]+",
    "--top-ports": r"[0-9]{1,5}",
    "--exclude-ports": r"[TU0-9:,-]+",
    "--version-intensity": r"[0-9]",
    "--max-retries": r"[0-9]{1,2}",
    "--min-rate": r"[0-9]{1,6}",
    "--max-rate": r"[0-9]{1,6}",
    "--host-timeout": r"[0-9]{1,6}(?:ms|s|m|h)?",
    "--exclude": r"[0-9][0-9.,/-]*",
}


def _refazer(scan):
    """O comando do scan sem as opções de gravar arquivo, ou "" se sobrar algo fora da lista permitida."""
    comando = comando_nmap.ler(scan.comando)
    if not comando.certo or not _alvos_confiaveis(comando.alvos, scan.maquinas):
        return ""
    prontos = ["nmap"]
    if comando.letras & comando_nmap.COMO_ROOT or "-O" in comando.opcoes:
        prontos.insert(0, "sudo")
    for opcao, valor in comando_nmap.partes(comando_nmap.separar(scan.comando)[1:]):
        if opcao in SEM_EFEITO:
            continue
        if opcao and not re.fullmatch(PERMITIDAS.get(opcao, r"(?!)"), valor):
            return ""
        if not opcao:
            prontos.append(valor.replace("*", "0-255"))  # o terminal trocaria o * por nomes de arquivos
        elif opcao in ("-s", "-P", "-v", "-T") or valor == "-":
            prontos.append(opcao + ("n" if opcao == "-P" and valor in "0ND" else valor))
        else:
            prontos += [opcao, valor] if valor else [opcao]
    pronto = " ".join(prontos)
    return pronto if len(pronto) <= 500 and COMANDO.fullmatch(pronto) else ""


def _alvos_confiaveis(alvos, maquinas):
    """Os alvos são os das máquinas deste scan, e não redes enormes?

    O arquivo pode ter sido alterado para a pessoa testar o endereço de outro. Por isso, cada alvo da
    internet precisa ter uma máquina do scan. Em uma rede interna, basta uma máquina no total.
    """
    if not 0 < len(alvos) <= MAX_ALVOS:
        return False
    ips = [ipaddress.ip_address(ip) for ip in maquinas]
    nomes = {m.nome.lower().rstrip("."): m.endereco for m in maquinas.values() if m.nome}
    total = publicos = achados = 0
    for alvo in map(ler_alvo, alvos):
        if isinstance(alvo, str):  # um pedaço do nome de um arquivo pode parecer um alvo
            alvo = ler_alvo("127.0.0.1" if alvo == "localhost" else nomes.get(alvo, ""))
            if isinstance(alvo, str):
                return False
        tem = any(dentro(ip, [alvo]) for ip in ips)
        quantos = _quantos(alvo)
        if not _interno(alvo):
            publicos += quantos
            if not tem or not _uma_rede(alvo):
                return False
        total, achados = total + quantos, achados + tem
    return achados > 0 and total <= MAX_REDE and publicos <= MAX_PUBLICOS


def _uma_rede(alvo):
    """Só o último número varia? Em 0-255.0.0.5, cada endereço é de um dono diferente."""
    return isinstance(alvo, ipaddress.IPv6Network) or all(bin(n).count("1") == 1 for n in alvo[:3])


def _quantos(alvo):
    """Número de endereços de uma faixa IPv4 ou de uma rede IPv6."""
    if isinstance(alvo, ipaddress.IPv6Network):
        return alvo.num_addresses
    total = 1
    for octeto in alvo:
        total *= bin(octeto).count("1")
    return total


def _interno(alvo):
    """Todos os endereços do alvo são de redes internas ou da própria máquina?"""
    if isinstance(alvo, ipaddress.IPv6Network):
        return alvo.is_private or alvo.is_link_local
    return any(all(a & ~b == 0 for a, b in zip(alvo, rede, strict=True)) for rede in INTERNAS)


INTERNAS = [
    comando_nmap.faixa(x)
    for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")
]


def _das_portas_abertas(mudancas):
    """As portas citadas em cada mudança, "3306/tcp", sem confiar no que está escrito."""
    citadas = [p for m in mudancas for p in ([m.porta] if m.porta else PORTA.findall(m.depois))]
    return [p for p in citadas if PORTA.fullmatch(p)]


def proximo(mudancas):
    """(título, comando) para ver melhor uma máquina, ou None. O comando é sempre seguro de copiar."""
    ip = _endereco(mudancas[0].maquina) if mudancas else None
    if not ip:
        return None
    seis = "-6 " if ":" in ip else ""
    tipos = {m.tipo for m in mudancas}

    def ver(titulo, portas, opcao="-sV"):
        proto = "/tcp" if any(p.endswith("/tcp") for p in portas) else "/udp"  # um protocolo por vez
        numeros = sorted({int(p.split("/")[0]) for p in portas if p.endswith(proto)})[:20]
        nmap = "nmap" if proto == "/tcp" else "sudo nmap -sU"
        return titulo, f"{nmap} {seis}{opcao} -p {','.join(map(str, numeros))} {ip}"

    novas = _das_portas_abertas(m for m in mudancas if m.tipo in (NOVA, ABRIU))
    caladas = _das_portas_abertas(m for m in mudancas if m.tipo == FECHOU and SEM_RESPOSTA in m.depois)
    incertas = _das_portas_abertas(m for m in mudancas if m.tipo == INCERTA)
    if novas:
        titulo_ = "Ver o programa da porta nova" if len(novas) == 1 else "Ver os programas das portas novas"
        passo = ver(titulo_, novas)
    elif NOVA in tipos:
        passo = "Ver as portas desta máquina", f"nmap {seis}{ip}"
    elif SUMIU in tipos:
        passo = "Ver se ela está ligada", f"nmap {seis}-sn {ip}"
    elif caladas:
        passo = ver("Ver por que não houve resposta", caladas, "--reason")
    elif incertas:
        passo = ver("Testar o que não deu para confirmar", incertas)
    elif any(m.tipo == INCERTA and m.texto != OUTRO_APARELHO for m in mudancas):
        passo = "Ver se ela está ligada", f"nmap {seis}-sn {ip}"
    else:
        return None
    return passo if COMANDO.fullmatch(passo[1]) else None


# ---------------------------------------------------------------- mostrar


def por_maquina(comparacao):
    """{endereço: [Mudanca]}, com as máquinas na ordem da mudança mais importante de cada uma."""
    grupos = {}
    for m in comparacao.mudancas:
        grupos.setdefault(m.maquina, []).append(m)
    return grupos


def nome_do_tipo(mudanca):
    """A palavra que resume a mudança. Uma porta sem resposta não é chamada de fechada."""
    if mudanca.tipo == FECHOU and mudanca.depois == SEM_RESPOSTA:
        return SEM_RESPOSTA
    if mudanca.tipo == INCERTA and FORA in (mudanca.antes, mudanca.depois):
        return FORA
    return NOMES[mudanca.tipo]


def titulo(comparacao):
    """ "5 mudanças em 3 máquinas", sem contar as incertas.

    "Nada mudou" só aparece quando não há incertas nem avisos. Se houver, é "Nenhuma mudança confirmada".
    """
    certas = [m for m in comparacao.mudancas if m.tipo != INCERTA]
    if not certas:
        return "Nenhuma mudança confirmada" if comparacao.mudancas or comparacao.avisos else "Nada mudou"
    n, maquinas = len(certas), len({m.maquina for m in certas})
    return (
        f"{_milhar(n)} mudança{'s' if n > 1 else ''} em"
        f" {_milhar(maquinas)} máquina{'s' if maquinas > 1 else ''}"
    )


def quando(scan):
    """Data de um scan, ou "sem data"."""
    return f"{scan.data:%d/%m/%Y %H:%M}" if scan.data else "sem data"


def valores(mudanca):
    """ "Apache 2.4.49 → Apache 2.4.62"."""
    return " → ".join(x for x in (mudanca.antes, mudanca.depois) if x)


def resumo(comparacao):
    """Texto para copiar ou guardar, com as datas, os avisos e uma linha por mudança."""
    linhas = [
        f"Comparação de scans: {titulo(comparacao)}",
        f"Antes: {comparacao.antes.arquivo}, {quando(comparacao.antes)}",
        f"Depois: {comparacao.depois.arquivo}, {quando(comparacao.depois)}",
    ]
    if comparacao.avisos:
        linhas += ["", "Compare com cuidado:", *(f"- {a}" for a in comparacao.avisos)]
    certas = [m for m in comparacao.mudancas if m.tipo != INCERTA]
    incertas = [m for m in comparacao.mudancas if m.tipo == INCERTA]
    for parte, lista in (("O que mudou:", certas), ("Não deu para confirmar:", incertas)):
        if lista:
            linhas += ["", parte]
        for m in lista:
            detalhe = f" ({valores(m)})" if valores(m) else ""
            linhas.append(f"- {m.maquina}, {nome_do_tipo(m)}: {m.texto}{detalhe}")
    return segredos.esconder("\n".join(linhas))[0]


def explicar(mudancas):
    """[(título, texto, classe)] do que as mudanças de uma máquina podem significar.

    classe é "aviso" (merece atenção), "ok" (melhorou) ou None.
    """
    tipos, blocos = {m.tipo for m in mudancas}, []
    if NOVA in tipos:
        texto = (
            "Pode ser um aparelho novo, ou um que estava desligado no primeiro scan. Descubra de quem ela é."
        )
        blocos.append(("Você conhece esta máquina?", texto, "aviso"))
    blocos += _explicar_abertas([m for m in mudancas if m.tipo in (NOVA, ABRIU)])
    if SUMIU in tipos:
        texto = (
            "Ela pode estar desligada, bloqueada por um firewall ou com outro endereço. Isso não prova que"
            " ela saiu da rede."
        )
        blocos.append(("A máquina não respondeu", texto, None))
    finais = [m.depois for m in mudancas if m.tipo == FECHOU]
    if any(SEM_RESPOSTA not in x for x in finais):
        texto = "Menos portas abertas, menos entradas. Confira só se alguém ainda precisava do serviço."
        blocos.append(("Fechar o que não se usa é bom", texto, "ok"))
    if any(SEM_RESPOSTA in x for x in finais):
        texto = "Um firewall pode estar bloqueando. O serviço pode continuar ligado atrás dele."
        blocos.append(("Uma porta pode ter sido bloqueada", texto, None))
    blocos += [_explicar_versao(m) for m in mudancas if m.tipo == VERSAO]
    if any(m.texto == OUTRO_APARELHO for m in mudancas):
        texto = "O endereço físico (MAC) mudou. Alguns celulares trocam de MAC sozinhos. Confira de quem é."
        blocos.append(("Pode ser outro aparelho", texto, "aviso"))
    if any(m.tipo == INCERTA and m.texto != OUTRO_APARELHO for m in mudancas):
        texto = "Um dos scans não trouxe a resposta inteira. Repita os dois do mesmo jeito para ter certeza."
        blocos.append(("Não deu para confirmar tudo", texto, None))
    return list(dict.fromkeys(blocos))


def _explicar_abertas(mudancas):
    """O que perguntar sobre as portas novas, com uma dica para cada tipo de serviço."""
    n = len(_das_portas_abertas(mudancas))
    if not n:
        return []
    # só o nome do serviço, e não o do programa, que o servidor escolhe
    servicos = " ".join(m.texto if m.porta else m.depois for m in mudancas)
    dicas = [dica for nomes, dica in DICAS if any(re.search(rf"\b{x}\b", servicos) for x in nomes)]
    if n == 1:
        return [("Porta nova merece uma pergunta", "\n".join(dicas or [QUEM_ABRIU]), "aviso")]
    geral = QUEM_ABRIU.replace("esta porta", "estas portas").replace("o serviço", "um serviço")
    return [("Portas novas merecem uma pergunta", "\n".join(dicas or [geral]), "aviso")]


def _explicar_versao(m):
    a, d = achar_versoes(m.antes), achar_versoes(m.depois)
    mudou = f"O programa da porta {_numero(m.porta)} mudou"
    if not (a and d):
        return mudou, "Pode ser uma atualização ou outro programa. Confira se foi de propósito.", None
    a, d = a[0], d[0]
    if a["nome"] != d["nome"]:
        texto = f"Era {a['nome']} e agora é {d['nome']}. Confira se a troca foi de propósito."
        return mudou, texto, "aviso"
    antiga, nova = ([int(n) for n in re.findall(r"[0-9]+", v["versao"])] for v in (a, d))
    if nova == antiga:
        return mudou, "O número da versão é o mesmo. Pode ser só um detalhe da resposta.", None
    if nova < antiga:
        texto = "Uma versão antiga pode trazer de volta falhas já corrigidas. Confira se foi de propósito."
        return f"O {a['nome']} voltou para uma versão mais antiga", texto, "aviso"
    da_antiga, da_nova = (falhas.ja_consultadas(v["cpe"], v["versao"]) for v in (a, d))
    texto = (
        "A versão antiga tem falhas conhecidas." if da_antiga else "Versões novas costumam corrigir falhas."
    )
    if da_nova:
        return f"O {a['nome']} foi atualizado", f"{texto} A nova também tem falhas conhecidas.", "aviso"
    return f"O {a['nome']} foi atualizado", texto, "ok"
