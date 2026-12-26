"""Lê scans salvos do nmap (-oX, -oG, -oN) e devolve o mesmo texto que ele mostra na tela.

Assim, o resto do Reconta não precisa saber de onde veio o resultado. Não usa a internet.
"""

import datetime
import re
import shlex
import stat
import xml.etree.ElementTree as ET
from pathlib import Path

import comando_nmap
import leitor_portas
import pagina
import segredos

MAX_ARQUIVO = 30_000_000  # letras
MAX_COMANDO = 3000  # um comando maior seria cortado, e pareceria outro
MESES = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
XML = re.compile(r"<nmaprun\b|<host\b[^<>]{0,500}>\s{0,99}<status\b")
CABECALHO = re.compile(r"^# Nmap (\S+) scan initiated \w+ (\w+) +(\d+) (\d\d:\d\d):\d\d (\d{4})\b.*$", re.M)
FIM = re.compile(r"^# Nmap done at .*? -- (.+)$", re.M)
LINHA_G = re.compile(r"^Host: (\S+) \((\S*)\)\t(.+)$", re.M)
QUANDO = r"\w+ (\w+) +([0-9]{1,2}) ([0-9]{2}:[0-9]{2}:[0-9]{2}) ([0-9]{4})"
# data, hora e comando, como o -oN e o -oG gravam
ORIGEM = re.compile(rf"^# Nmap \S+ scan initiated {QUANDO}(?: as: (.*))?$", re.M)
TESTADAS_G = re.compile(r"^# Ports scanned: (TCP\(.*)$", re.M)  # só aparece com -v
DO_ARQUIVO = "# Nmap as: "  # linha que guarda o comando gravado no arquivo. O motor a lê e não a mostra
PORTA_G = re.compile(r"(\d+)/([^/]+)/(\w+)/[^/]*/([^/]*)/[^/]*/([^/]*)/")


class FalhaArquivo(Exception):
    """O arquivo não pode ser lido. A mensagem já está pronta para mostrar."""


def abrir(caminho):
    """Texto de um scan salvo, já convertido. Lança FalhaArquivo com o motivo se não der."""
    texto = ler(caminho)
    return texto[: pagina.MAX_PAGINA + 1] if pagina.parece(texto) else converter(texto)


def ler(caminho):
    """Texto do arquivo como está gravado. Lança FalhaArquivo se ele for grande demais ou de outro tipo."""
    caminho = Path(caminho)
    try:
        if not stat.S_ISREG(caminho.stat().st_mode):  # uma pasta ou um cano, que poderia nunca acabar
            raise FalhaArquivo("Isto não é um arquivo comum. Escolha um scan salvo.")
        with open(caminho, encoding="utf-8", errors="replace") as f:
            texto = f.read(MAX_ARQUIVO + 1)
        if len(texto) > MAX_ARQUIVO:
            raise FalhaArquivo("O arquivo é grande demais. Salve o scan de menos máquinas por vez.")
    except OSError as e:
        raise FalhaArquivo(
            "Não consegui abrir o arquivo. Se ele foi criado com sudo, rode: sudo chown $USER -- "
            + shlex.quote(segredos.limpar(caminho.name))
            if isinstance(e, PermissionError)
            else "Não encontrei esse arquivo."
        ) from e
    if pagina.parece(texto) and "\0" not in texto:
        return texto
    if "\0" in texto or not (XML.search(texto) or "Nmap" in texto or leitor_portas.detectar(texto)):
        raise FalhaArquivo(
            "Não reconheci este arquivo. Escolha um scan do nmap (.nmap, .xml ou .gnmap)"
            " ou uma página (.html)."
        )
    return texto


def origem(texto):
    """(data, comando, portas testadas) de um texto que converter ainda não mudou.

    A data é None e o comando é "" se o arquivo não disser. As portas são {protocolo: "1-100,443"}, ou None.
    """
    if XML.search(texto):
        return _origem_do_xml(texto)
    lista = TESTADAS_G.search(texto)
    lista = re.findall(r"(TCP|UDP|SCTP)\(\d*;([^()]*)\)", lista[1]) if lista else []
    testadas = {proto.lower(): portas for proto, portas in lista if portas} or None
    if not (m := ORIGEM.search(texto)):
        return None, "", testadas
    return _data(*m.groups()[:4]), (m[5] or "").strip(), testadas


def _data(mes, dia, hora, ano):
    """Data escrita como Dec 25 19:17:38 2026, ou None se ela não existir."""
    try:
        return datetime.datetime.fromisoformat(f"{ano}-{MESES.index(mes) + 1:02}-{int(dia):02} {hora}")
    except ValueError:
        return None


def _origem_do_xml(texto):
    """O mesmo que origem, lendo só o começo do XML, antes da primeira máquina."""
    data, comando, testadas = None, "", {}
    for momento, e in _eventos(_xml_limpo(texto) or ""):
        if momento == "start" and e.tag == "nmaprun":
            # a hora escrita é a do computador que rodou o scan, como no -oN e no -oG
            escrita = re.fullmatch(QUANDO, e.get("startstr", ""))
            segundos = _numero(e.get("start"))
            data = _data(*escrita.groups()) if escrita else None
            data = data or (datetime.datetime.fromtimestamp(segundos) if segundos else None)
            comando = e.get("args", "").strip()
        elif momento == "start" and e.tag == "scaninfo":
            testadas[e.get("protocol", "")] = e.get("services", "")
        elif momento == "start" and e.tag == "host":
            break
    return data, comando, testadas or None


def converter(texto):
    """Troca XML ou -oG pelo texto normal do nmap. Outros textos voltam iguais."""
    if leitor_portas.detectar(texto) == "masscan":
        return texto  # tem formatos próprios, lidos em leitor_portas
    if XML.search(texto):
        return _do_xml(texto) or texto
    texto = CABECALHO.sub(_inicio_do_comentario, texto)
    texto = FIM.sub(r"Nmap done: \1", texto)
    return _do_g(texto) if LINHA_G.search(texto) else texto


def _inicio_do_comentario(m):
    versao, mes, dia, hora, ano = m.groups()
    if mes not in MESES:
        return m.group()
    inicio = _inicio(versao, f"{ano}-{MESES.index(mes) + 1:02}-{int(dia):02} {hora}")
    return "\n".join([inicio, *_linha_do_comando(m.group().partition(" as: ")[2])])


def _linha_do_comando(comando):
    """[linha com o comando gravado no arquivo], sem senhas nem o caminho do nmap, ou []."""
    toks = comando_nmap.separar(comando_nmap.sem_senhas(segredos.limpar(comando.strip())))
    if not toks or Path(toks[0]).name != "nmap":
        return []
    linha = DO_ARQUIVO + shlex.join(["nmap", *(t for t in toks[1:] if t != "--privileged")])
    return [linha] if len(linha) <= MAX_COMANDO and linha.isprintable() else []


def sem_comando(texto):
    """O texto sem as linhas que só servem para o Reconta saber como o scan foi feito."""
    return "\n".join(x for x in texto.split("\n") if not x.startswith(DO_ARQUIVO))


def _inicio(versao, quando):
    """Primeira linha do nmap. A data serve para comparar dois scans do mesmo alvo."""
    return f"Starting Nmap {versao} ( https://nmap.org ) at {quando}"


def _tabela(portas, com_versao):
    """Tabela de portas. Cada porta é (porta/protocolo, estado, serviço, programa, linhas dos scripts)."""
    if not portas:
        return []
    linhas = ["PORT STATE SERVICE" + (" VERSION" if com_versao else "")]
    for porta, estado, servico, programa, scripts in portas:
        linhas += [f"{porta} {estado} {servico} {programa}".rstrip(), *scripts]
    return linhas


# ---------------------------------------------------------------- formato -oG


def _do_g(texto):
    """Junta as linhas de cada máquina, que no -oG vêm separadas por assunto."""
    maquinas = {}
    for ip, nome, resto in LINHA_G.findall(texto):
        maquinas.setdefault((ip, nome), []).append(resto)
    com_versao = any(p[4] for p in PORTA_G.findall(texto)) or "?/" in texto
    linhas = LINHA_G.sub("", texto).strip().split("\n")
    inicio = [x for x in linhas if x.startswith(("Starting Nmap", DO_ARQUIVO))]
    fim = [x for x in linhas if x.startswith("Nmap done")]
    saida = []
    for (ip, nome), partes in maquinas.items():
        tudo = "\t".join(partes)
        if "Status: Down" in tudo:
            continue
        saida += [
            f"Nmap scan report for {nome} ({ip})" if nome else f"Nmap scan report for {ip}",
            "Host is up.",
        ]
        portas = [
            (f"{porta}/{proto}", estado, servico.replace("|", "/"), programa.replace("|", "/"), [])
            for porta, estado, proto, servico, programa in PORTA_G.findall(tudo)
        ]
        if escondidas := re.search(r"Ignored State: (\S+) \((\d+)\)", tudo):
            estado, n = escondidas.groups()
            if not portas:
                saida.append(f"All {n} scanned ports on {ip} are in ignored states.")
            saida.append(f"Not shown: {n} {estado} ports")
        saida += _tabela(portas, com_versao)
        if sistema := re.search(r"\tOS: ([^\t]+)", tudo):
            saida.append(f"OS details: {sistema.group(1)}")
        saida.append("")
    return "\n".join([*inicio, *saida, *fim])


# ---------------------------------------------------------------- formato -oX


def _do_xml(texto):
    """Converte o XML. Se ele estiver cortado no meio, aproveita as máquinas que já terminaram."""
    texto = _xml_limpo(texto)
    if texto is None:
        return None
    saida, fim, inicio, com_versao, aberta = [], [], [], False, None
    for momento, e in _eventos(texto):
        if momento == "start" and e.tag == "nmaprun":
            quando = datetime.datetime.fromtimestamp(_numero(e.get("start")))
            inicio = [_inicio(e.get("version", "?"), f"{quando:%Y-%m-%d %H:%M}")]
            inicio += _linha_do_comando(e.get("args", ""))
            comando = comando_nmap.ler(e.get("args", ""))
            com_versao = "V" in comando.letras or "-A" in comando.opcoes
        elif momento == "start" and e.tag == "host":
            aberta = e
        elif momento == "end" and e.tag == "host":
            saida += _maquina(e, com_versao)
            aberta = None
        elif momento == "end" and e.tag == "runstats":
            fim = _resumo(e)
    if aberta is not None and aberta.find("ports/port") is not None:
        saida += _maquina(aberta, com_versao)  # o arquivo acabou no meio desta máquina
    if inicio and not fim:
        fim = ["O scan salvo não terminou."]
    if not saida and not inicio:
        return None
    return "\n".join([*inicio, *saida, *fim])


def sem_comentarios(texto):
    """O texto sem os comentários e as instruções do XML."""
    return _sem_trechos(_sem_trechos(texto, "<?", "?>"), "<!--", "-->")


def _xml_limpo(texto):
    """O XML sem comentários nem DOCTYPE, ou None se ele tiver algo que o nmap não escreve."""
    texto = re.sub(r"<!DOCTYPE[^<>\[]{0,500}>", "", sem_comentarios(texto), count=1)
    if "<!" in texto.replace("<![CDATA[", ""):
        return None  # o nmap não define entidades: não abrir um XML preparado para travar o programa
    return texto


def _sem_trechos(texto, comeco, fim):
    """Tira os comentários do XML em uma passada só. Um que não fecha fica, e o arquivo é recusado depois."""
    partes, i = [], 0
    while (a := texto.find(comeco, i)) >= 0 and (b := texto.find(fim, a)) >= 0:
        partes.append(texto[i:a])
        i = b + len(fim)
    return "".join([*partes, texto[i:]])


def _numero(texto):
    """O número, ou 0 se o arquivo trouxer outra coisa. O limite cabe em uma data."""
    return int(texto) if re.fullmatch(r"[0-9]{1,10}", texto or "") else 0


def _eventos(texto):
    """Começo e fim de cada parte do XML, até o primeiro defeito."""
    leitor = ET.XMLPullParser(["start", "end"])
    try:
        leitor.feed("<raiz>")  # permite ler também só um pedaço, selecionado no terminal
        for linha in texto.split("\n"):
            leitor.feed(linha + "\n")
            yield from leitor.read_events()
    except ET.ParseError:
        pass


def _resumo(e):
    """Última linha do nmap, com o total de máquinas."""
    hosts, final = e.find("hosts"), e.find("finished")
    if hosts is None:
        return []
    total, ligadas = hosts.get("total", "0"), hosts.get("up", "0")
    tempo = f" scanned in {final.get('elapsed')} seconds" if final is not None else ""
    linhas = ["Note: Host seems down."] if (total, ligadas) == ("1", "0") else []
    plural = "" if total == "1" else "es"
    return linhas + [
        f"Nmap done: {total} IP address{plural} ({ligadas} host{'' if ligadas == '1' else 's'} up){tempo}"
    ]


def _maquina(host, com_versao):
    """Todas as linhas de uma máquina."""
    estado = host.find("status")
    if estado is not None and estado.get("state") != "up":
        return []
    enderecos = {a.get("addrtype"): a for a in host.findall("address")}
    ip = next((enderecos[t].get("addr") for t in ("ipv4", "ipv6") if t in enderecos), "?")
    nome = host.find("hostnames/hostname")
    titulo = f"{nome.get('name')} ({ip})" if nome is not None else ip
    linhas = [f"Nmap scan report for {titulo}", "Host is up."]
    portas = [_porta(p, com_versao) for p in host.iterfind("ports/port")]
    extras = []
    for x in host.iterfind("ports/extraports"):
        motivo = x.find("extrareasons")
        proto = f" {motivo.get('proto')}" if motivo is not None and motivo.get("proto") else ""
        razao = f" ({motivo.get('reason')})" if motivo is not None else ""
        extras.append((_numero(x.get("count")), f"{x.get('count')} {x.get('state')}{proto} ports{razao}"))
    if extras and not portas:
        total = sum(n for n, _ in extras)
        linhas.append(f"All {total} scanned ports on {titulo} are in ignored states.")
    if extras:
        linhas.append("Not shown: " + ", ".join(t for _, t in extras))
    probed = any(s.get("method") == "probed" for s in host.iterfind("ports/port/service"))
    linhas += _tabela(portas, com_versao or probed)
    if "mac" in enderecos:
        fabricante = enderecos["mac"].get("vendor")
        linhas.append(f"MAC Address: {enderecos['mac'].get('addr')} ({fabricante or 'Unknown'})")
    linhas += [f"OS details: {o.get('name')}" for o in host.iterfind("os/osmatch[@accuracy='100']")][:1]
    if any(s.get("servicefp") for s in host.iterfind("ports/port/service")):
        linhas.append("1 service unrecognized despite returning data.")
    if scripts := [linha for s in host.iterfind("hostscript/script") for linha in _script(s)]:
        linhas += ["Host script results:", *scripts]
    return [*linhas, ""]


def _porta(p, com_versao):
    """Dados de uma porta, no formato que _tabela recebe."""
    s = p.find("service")
    dados = s.attrib if s is not None else {}
    nome = ("ssl/" if dados.get("tunnel") == "ssl" else "") + dados.get("name", "unknown")
    estado = p.find("state")
    palpite = (
        com_versao and dados.get("method") == "table" and estado is not None and estado.get("state") == "open"
    )
    if dados.get("servicefp") or palpite:  # o nmap não reconheceu o serviço e supôs pelo número da porta
        nome += "?"
    programa = " ".join(dados[k] for k in ("product", "version") if dados.get(k))
    if dados.get("extrainfo"):
        programa += f" ({dados['extrainfo']})"
    scripts = [linha for x in p.findall("script") for linha in _script(x)]
    return (
        f"{p.get('portid')}/{p.get('protocol')}",
        estado.get("state") if estado is not None else "unknown",
        nome,
        programa.strip(),
        scripts,
    )


def _script(s):
    """Resposta de um script, com os mesmos | e |_ que o nmap desenha."""
    linhas = f"{s.get('id')}: {s.get('output', '')}".rstrip("\n").split("\n")
    return [f"| {linha}" for linha in linhas[:-1]] + [f"|_{linhas[-1]}"]
