"""Conferir de novo: lê um relatório salvo e diz o que ainda aparece depois das correções.

O relatório leva, no fim do arquivo, a lista de achados em um formato que o Reconta lê. É só o que já está
escrito nele. O arquivo pode ter sido alterado por alguém, por isso cada dado é conferido na leitura.
"""

import base64
import binascii
import dataclasses
import datetime
import json
import re
import zlib

import certeza
import investigacao as inv_
import segredos
from comum import nome_oficial
from scan_salvo import MAX_ARQUIVO, FalhaArquivo

MARCA = b"reconta-dados:"
DADOS = re.compile(MARCA + rb"([A-Za-z0-9+/=]+)")
FORMATO = 1  # muda se um dia a lista mudar de jeito
MAX_DADOS, MAX_PONTOS = 2_000_000, 500
AINDA, SUMIU, FALTA = "Ainda aparece", "Não aparece mais", "Falta conferir"
DESCARTADO = "Não se aplica"  # ainda aparece, mas a pessoa marcou que não é um problema
SEM_RESPOSTA = re.compile(
    r"NT_STATUS_(?:HOST_UNREACHABLE|IO_TIMEOUT|CONNECTION_REFUSED)|No Response from"
    r"|Host seems down|timed out|[Cc]ould(?: not|n't) resolve|[Ff]ailed to connect|ERROR Opening"
    r"|appears to be down|NXDOMAIN|no servers could be reached",
)
PERIGO = re.compile(r"[;|&$`<>(){}\\\n!~*?#'\"]")  # o terminal faria mais do que rodar a ferramenta
VALOR = re.compile(r"[+@]?(?:https?://|//)?[A-Za-z0-9][\w.:,/-]*", re.A)  # alvo, porta ou número
# Só estas opções ganham o botão Copiar. As outras podem gravar ou enviar arquivos e rodar código.
SIMPLES = {
    "nmap": r"-s[VSTUnC]{1,3}|-Pn|-p[\w,:-]*|-[FOAn6]|-v{1,3}|-T[0-5]?|"
    r"--(?:top-ports|open|reason|version-all)",
    "curl": r"-[sSIiLvkm]+|--(?:head|location|silent|max-time)",
    "whatweb": r"-[av]",
    "wafw00f": r"-a",
    "dnsrecon": r"-[dt]",
    "host": r"-[ta]",
    "subfinder": r"-(?:d|all|silent)",
    "theHarvester": r"-[dbl]",
    "amass": r"-(?:d|passive)",
    "httpx": r"-(?:u|sc|title|td|tech-detect|status-code|server|ip|cdn)",
    "arp-scan": r"-[lI]|--localnet",
    "rustscan": r"-[apr]|--|-s[VC]{1,2}|-Pn",
    "masscan": r"-p[\w,:-]*|--(?:rate|top-ports)",
    "nbtscan": r"-[vrh]",
    "smbclient": r"-[NLg]",
    "enum4linux": r"-[aUSPGoni]",
    "enum4linux-ng": r"-[AUGSPOIN]",
    "snmpwalk": r"-[vc]\w*",
}
SEM_SMB = "neither SMB nor LDAP are accessible", "Server doesn't allow session"  # o enum4linux avisa assim
DA_VERSAO = re.compile(r" com falhas conhecidas$| sem suporte$|: falhas não consultadas$")


@dataclasses.dataclass(frozen=True)
class Ponto:
    """Um achado do relatório anterior."""

    maquina: str
    titulo: str
    nivel: int
    porta: str
    comando: str  # vazio se a pessoa não tinha selecionado o comando

    @property
    def nome(self):
        """O título. Uma falha não consultada vira só a versão, que é o que dá para conferir."""
        return self.titulo.replace(": falhas não consultadas", ", versão visível")

    @property
    def da_para_copiar(self):
        """O comando é só de uma ferramenta conhecida, sem nada escondido depois dele?"""
        programa = self.comando.removeprefix("sudo ").split(" ")[0]
        nome = nome_oficial(programa)
        permitidas = SIMPLES.get(nome, "(?!)")
        return (
            bool(nome)
            and not PERIGO.search(self.comando)
            and all(VALOR.fullmatch(t) or re.fullmatch(permitidas, t, re.A) for t in self.comando.split()[1:])
        )


@dataclasses.dataclass
class Anterior:
    """O que o relatório salvo conta."""

    nome: str
    alvo: str
    autorizacao: str
    responsavel: str
    data: str
    versao: int
    pontos: list
    decisoes: dict = dataclasses.field(default_factory=dict)  # como em Investigacao


def _chave(maquina, titulo):
    """Os achados de uma versão mudam de nome quando as falhas são consultadas. Aqui, valem como um só."""
    return _texto(maquina), DA_VERSAO.sub("", _texto(titulo))


def _comandos(texto):
    """Comandos de um item, sem o que não muda o resultado."""
    return {" ".join(c.split()).removeprefix("sudo ") for c in texto.split("; ")}


def _comando(item):
    return "" if item.comando.endswith("(comando não selecionado)") else item.comando


def _limpo(valor):
    """O relatório esconde senhas, e a lista também precisa esconder."""
    return segredos.esconder(valor)[0] if isinstance(valor, str) else valor


def guardar(inv):
    """Lista de achados que vai no fim do relatório, já com a marca."""
    pontos = [Ponto(a.maquina, a.titulo, a.nivel, a.porta, _comando(a.item)) for a in inv_.achados(inv)]
    pontos += [p for p, situacao in conferir(inv) if situacao == FALTA]  # para não se perder no próximo
    dados = {
        "formato": FORMATO,
        **{c: _limpo(getattr(inv, c)) for c in ("nome", "alvo", "autorizacao", "responsavel")},
        "data": f"{datetime.date.today():%d/%m/%Y}",
        "versao": inv.versao,
        "decisoes": [[_limpo(m), _limpo(t), d] for (m, t), d in list(inv.decisoes.items())[:MAX_PONTOS]],
        "pontos": [[_limpo(x) for x in dataclasses.astuple(p)] for p in pontos[:MAX_PONTOS]],
    }
    return MARCA + base64.b64encode(zlib.compress(json.dumps(dados, ensure_ascii=False).encode()))


def tem_dados(caminho):
    """O arquivo é um relatório que o Reconta sabe ler?"""
    try:
        with open(caminho, "rb") as f:
            return bool(DADOS.search(f.read(MAX_ARQUIVO)))
    except OSError:
        return False


def ler(caminho):
    """O relatório salvo. Lança FalhaArquivo com o motivo se não der."""
    try:
        with open(caminho, "rb") as f:
            achados = DADOS.findall(f.read(MAX_ARQUIVO))
    except OSError as e:
        raise FalhaArquivo("Não consegui abrir o arquivo.") from e
    if not achados:
        raise FalhaArquivo(
            "Não achei a lista de achados. Escolha um relatório salvo pelo Reconta 0.19 ou mais novo."
        )
    try:
        texto = zlib.decompressobj().decompress(base64.b64decode(achados[-1]), MAX_DADOS)
        return _montar(json.loads(texto))
    except (binascii.Error, zlib.error, ValueError, KeyError, TypeError, OverflowError, RecursionError) as e:
        raise FalhaArquivo("A lista de achados deste relatório está estragada.") from e


def _texto(valor, maximo=300):
    if not isinstance(valor, str):
        raise TypeError
    return "".join(c for c in valor if c.isprintable())[:maximo]


def _montar(dados):
    if dados["formato"] != FORMATO:
        raise FalhaArquivo("Este relatório é de uma versão mais nova. Atualize o Reconta.")
    pontos = []
    for maquina, titulo, nivel, porta, comando in dados["pontos"][:MAX_PONTOS]:
        if nivel not in range(5):
            raise ValueError
        nomes = _texto(maquina), _texto(titulo)
        pontos.append(Ponto(*nomes, int(nivel), _texto(porta), _texto(comando, 1000)))
    textos = [_texto(dados[c]) for c in ("nome", "alvo", "autorizacao", "responsavel", "data")]
    decisoes = {
        (_texto(maquina), _texto(titulo)): decisao
        for maquina, titulo, decisao in dados.get("decisoes", [])[:MAX_PONTOS]  # a 0.24 não guardava
        if decisao in (certeza.MARCOU, certeza.DESCARTOU)
    }
    return Anterior(*textos, int(dados["versao"]), pontos, decisoes)


def comecar(anterior):
    """Nova investigação, que é a versão seguinte do mesmo relatório."""
    inv = inv_.Investigacao(anterior.nome, anterior.alvo, anterior.autorizacao, anterior.responsavel)
    inv.versao, inv.anterior = anterior.versao + 1, anterior
    inv.decisoes = dict(anterior.decisoes)
    return inv


def _respondeu(item, maquina):
    """A máquina respondeu a este comando? Sem isso, não aparecer não quer dizer nada."""
    if item.r is None:
        dns = item.ficha.get("dns")
        return isinstance(dns, dict) and dns["existe"]
    if item.r["ferramenta"] == "nmap":
        ligada = rf"^Nmap scan report for (?!.*\[host down).*(?<![\w.-]){re.escape(maquina)}(?![\w.-])"
        return re.search(ligada, item.texto, re.M) is not None
    if item.r["ferramenta"] in ("enum4linux", "enum4linux-ng"):
        return not any(x in item.texto for x in SEM_SMB)
    return not SEM_RESPOSTA.search(item.texto)


def conferir(inv):
    """[(ponto, situação)] de cada achado do relatório anterior.

    Só diz que não aparece mais quando o mesmo comando rodou de novo e a máquina respondeu.
    """
    if not inv.anterior:
        return []
    agora = {_chave(a.maquina, a.titulo) for a in inv_.achados(inv)}
    fora = {_chave(a.maquina, a.titulo) for a in inv_.descartados(inv)} - agora
    lista = []
    for p in inv.anterior.pontos:
        if _chave(p.maquina, p.titulo) in agora:
            situacao = AINDA
        elif _chave(p.maquina, p.titulo) in fora:
            situacao = DESCARTADO
        elif p.comando and any(
            _comandos(p.comando) <= _comandos(item.comando) and _respondeu(item, p.maquina)
            for item in inv.itens
        ):
            situacao = SUMIU
        else:
            situacao = FALTA
        lista.append((p, situacao))
    return lista


def novos(inv):
    """Achados que não estavam no relatório anterior."""
    antes = {_chave(p.maquina, p.titulo) for p in inv.anterior.pontos}
    return [a for a in inv_.achados(inv) if _chave(a.maquina, a.titulo) not in antes]


def frase(inv):
    """Contagem em uma linha: 2 ainda aparecem, 1 não aparece mais e 3 faltam conferir."""
    situacoes = [s for _, s in conferir(inv)]
    partes = []
    for situacao, um, varios in (
        (AINDA, "ainda aparece", "ainda aparecem"),
        (SUMIU, "não aparece mais", "não aparecem mais"),
        (FALTA, "falta conferir", "faltam conferir"),
        (DESCARTADO, "não se aplica", "não se aplicam"),
    ):
        if n := situacoes.count(situacao):
            partes.append(f"{n} {um if n == 1 else varios}")
    return ", ".join(partes) or "nenhum achado para conferir"


def por_comando(inv, situacao=FALTA):
    """{comando: [pontos]} do que está em uma situação. Um comando confere vários pontos."""
    grupos = {}
    for p, s in conferir(inv):
        if s == situacao:
            grupos.setdefault(p.comando, []).append(p)
    return grupos
