"""Ponto de entrada da análise: recebe o texto do usuário e junta as respostas dos outros módulos.

Este arquivo não usa a rede e não executa nenhum comando do usuário.
As explicações ficam na pasta dados, que qualquer pessoa pode ler.
"""

import re
from pathlib import Path

import dominio
import enderecos
import leitor_portas
import leitor_site
import nmap
import pagina
import resultados
import ritmo
import scan_salvo
import segredos
import sugestoes
import tipo_maquina
import trilha
from comum import FERRAMENTAS, bloco, maior, mensagens_prontas, nome_oficial
from correcao import corrigir_comando
from duvidas import responder_duvida
from terminal import PREFIXO, RUIDO, TERMINAL, pelo_proxy, usa_proxy

NOMES = [*FERRAMENTAS, *(f["programa"] for f in FERRAMENTAS.values() if "programa" in f)]
NOMES = "|".join(sorted(NOMES, key=len, reverse=True)).replace("theHarvester", "the[Hh]arvester")
# "host" também é uma palavra comum: só vale como comando se vier uma opção, um nome com ponto ou um IP
# antes da ferramenta pode vir outro programa, como em: cat ips.txt | nmap -iL -
ANTES = rf"(?:(?:sudo\s+)?(?:{'|'.join(TERMINAL['programas'])})\s[^|;&]*[|;&]+\s*)?"
# O que o terminal escreve antes do comando: "$ ", "ana@kali:~$ ", "└─# ". Um texto do alvo, como o título
# de uma página com "$ curl …" no meio, não pode passar por comando da pessoa.
PEDACO = (  # (venv), [ana@pc ~], 12:30, ana@kali:~, ~/aula, └──╼
    r"(?:\([\w.-]+\)[^\w\s|$#]{0,3}|\[[^\]|\n]{0,80}\]|\d\d?:\d\d(?::\d\d)?|[\w.-]+[@㉿][\w.-]+(?::[^\s|$#]*)?|[~/][^\s|$#]*"
    r"|[^\w\s|$#]{1,8})"
)
PROMPT = rf"((?:{PEDACO}\s+){{0,4}}(?:{PEDACO}|[\w.-]+[@㉿][^\s|:]+:[^|$#]{{0,120}})?[$#]\s+)?"
PROMPT_CERTO = re.compile(r"^(?=.{0,80}[└@㉿])" + PROMPT.removesuffix("?") + r"\S")
LINHA_CMD = re.compile(
    rf"^{PROMPT}({ANTES}{PREFIXO}(?:/usr/s?bin/)?"
    rf"(?!host(?!\s+(?:-|\S*[.:]\S)))({NOMES})(?:\s+(.*))?)$"
)


LIMITE = re.compile(r"^https?://\S+ \[429\b|^(?:< )?HTTP/\S+ 429\b")
MAX_LETRAS = 200_000
MAX_LINHA = 4000
MAX_COMANDOS = 30
NAO_INSTALADO = re.compile(
    r"command not found: (\S+)$|(\S+): (?:command not found|comando não encontrado)$"  # zsh e bash
)


def preparar(texto):
    """(texto sem segredos, o que foi escondido), já na forma em que o Reconta lê e guarda."""
    texto = segredos.limpar(texto)
    if not pagina.parece(texto):
        texto = scan_salvo.converter(texto)  # no XML, um segredo pode estar com códigos, como &quot;
    return segredos.esconder(texto)


def resumir(blocos):
    """Uma ou duas frases com o principal, para mostrar no topo."""
    portas, maquinas, atual = {}, set(), 0
    for i, b in enumerate(blocos):
        if b["tipo"] == "secao":
            atual = i
        if b["tipo"] == "porta" and "/" in b["titulo"]:
            maquinas.add(atual)
            portas.setdefault(b["estado"], []).append(b["titulo"].split("/")[0])
    if portas:
        onde = f" em {len(maquinas)} máquinas" if len(maquinas) > 1 else ""

        def lista(p):
            p = list(dict.fromkeys(p))
            return ", ".join(p[:6]) + ("…" if len(p) > 6 else "")

        partes = [
            f"{len(p)} porta{'s' if len(p) > 1 else ''} {nome[len(p) > 1]}{onde} ({lista(p)})"
            for est, nome in (
                ("open", ("aberta", "abertas")),
                ("filtered", ("sem resposta clara", "sem resposta clara")),
                ("closed", ("fechada", "fechadas")),
            )
            if (p := portas.get(est))
        ]
        outros = sum(len(p) for e, p in portas.items() if e not in ("open", "filtered", "closed"))
        if outros:
            partes.append(f"{outros} indefinida{'s' if outros > 1 else ''}")
        return (", ".join(partes[:-1]) + " e " + partes[-1] if len(partes) > 1 else partes[0]) + "."
    prontos = list(dict.fromkeys(b["resumo"] for b in blocos if b.get("resumo")))
    if prontos:
        return " ".join(prontos[:2])
    for b in blocos:
        if b["tipo"] == "mensagem" and b["titulo"] in (
            "O host parece desligado",
            "Nenhuma porta foi confirmada como aberta",
            "O nome do alvo não foi encontrado",
        ):
            return b["titulo"] + "."
    ligadas = sum(b["tipo"] == "secao" and b["titulo"].startswith("Resultado de") for b in blocos)
    if ligadas:
        return "1 máquina respondeu." if ligadas == 1 else f"{ligadas} máquinas responderam."
    erros = [b for b in blocos if b["tipo"] == "erro"]
    if erros:
        return f"O comando tem {len(erros)} problema{'s' if len(erros) > 1 else ''} para corrigir."
    return ""


def _nao_instalado(programa):
    """Bloco para a mensagem do terminal de que o programa não existe."""
    nome = nome_oficial(programa)
    texto = "O terminal não encontrou o programa."
    if not nome:
        return bloco("mensagem", f"{programa} não está instalado", texto + " Confira também a digitação.")
    if FERRAMENTAS[nome].get("programa", programa) != programa:
        texto = f"No Kali, o nome do programa é {FERRAMENTAS[nome]['programa']}. Se ele também não existir,"
        texto += " instale com o comando abaixo."
        comando = f"sudo apt install {FERRAMENTAS[nome]['pacote']}"
        return bloco("info", f"{programa} tem outro nome no Kali", texto, comando=comando)
    comando = f"sudo apt install {FERRAMENTAS[nome]['pacote']}"
    return bloco(
        "info", f"{nome} não está instalado", texto + " Instale com o comando abaixo.", comando=comando
    )


def _o_que_faltou(r, trechos):
    """Diz qual linha a pessoa deixou de selecionar, quando isso impede uma resposta melhor."""
    linhas = [linha for _, linhas in trechos for linha in linhas]
    if r["portas"] and not r["alvo"] and not any("Nmap scan report" in linha for linha in linhas):
        return 'Selecione também a linha "Nmap scan report". Com o IP, eu monto o próximo comando para você.'
    if not r["portas"] and any(re.match(r"\|[ _]\S", linha) for linha in linhas):
        if not any("Host script results" in linha for linha in linhas):
            return "Selecione também a linha da porta, logo acima, para eu dizer de qual serviço é."
    return ""


def _pagina(texto):
    """Resposta para o código de uma página, com os cabeçalhos se vieram junto, como no curl -i."""
    comeco = re.sub(r"\\\n\s*", " ", texto[:MAX_LINHA])
    linhas = (x.strip() for x in comeco.split("\n"))
    primeira = next((x for x in linhas if x and not x.startswith("┌")), "")
    alvo = None
    primeira = re.sub(r"^((?:[^\w]*\s)?)wget\s", r"\1curl ", primeira)  # o endereço fica no mesmo lugar
    if m := LINHA_CMD.match(primeira):  # só o endereço que a pessoa escreveu no comando
        alvo = nmap.explicar_comando(m[2])["alvo"]
        alvo = alvo if not alvo or "://" in alvo else f"http://{alvo}"
    r = pagina.explicar(texto, resposta_vazia(), alvo or "")
    antes = [linha.strip() for linha in texto[: texto.find("<")].split("\n")]
    if any(leitor_site.INICIO.match(linha) for linha in antes):
        blocos, _ = leitor_site.curl(antes, r["alvo"])
        r["blocos"] += blocos
        r["versoes"] += [v for v in nmap.achar_versoes("\n".join(antes)) if v not in r["versoes"]]
    return r


def _comando_do_arquivo(cmd, linhas):
    """O comando que gerou estas linhas: o que a pessoa selecionou ou o gravado no scan salvo.

    Vem vazio se houver mais de um, porque não dá para saber qual gerou cada máquina.
    """
    gravados = [i for i, x in enumerate(linhas) if x.startswith(scan_salvo.DO_ARQUIVO)]
    if not gravados:
        return cmd or ""
    antes = any(x.startswith("Nmap scan report for") for x in linhas[: gravados[0]])
    comecos = sum(x.startswith("Starting Nmap") for x in linhas)
    if cmd or antes or len(gravados) > 1 or comecos > 1:
        return ""
    return linhas[gravados[0]].removeprefix(scan_salvo.DO_ARQUIVO)


def _limitado(cmd, linhas):
    """(avisos, comando mais lento) quando o site respondeu 429, o pedido para ir mais devagar."""
    if not any(LIMITE.search(linha) for linha in linhas):
        return [], None
    texto = "O servidor limitou os seus pedidos. Os resultados podem estar incompletos."
    texto += " Espere alguns minutos. Não tente contornar o limite: ele protege o serviço."
    return [bloco("aviso", "O site pediu para ir mais devagar", texto)], cmd and ritmo.mais_devagar(cmd)


def _tipos(nome, linhas, alvo):
    """Tipo provável das máquinas de um resultado de rede, sempre com o motivo."""
    if FERRAMENTAS[nome].get("alvo", "rede") != "rede":
        return []
    achadas = tipo_maquina.evidencias("\n".join(linhas), nome, _so_maquina(alvo) or "alvo")
    tipos = [(m, t) for m, e in achadas.items() if (t := tipo_maquina.supor(e))]
    if not tipos:
        return []
    if len(achadas) == 1:
        tipo, motivos = tipos[0][1]
        texto = f"Pistas: {'; '.join(motivos)}.\n{tipo_maquina.RESSALVA}"
        return [bloco("dica", tipo if tipo.startswith("Pode") else f"Parece: {tipo}", texto)]
    pares = [(m, f"{tipo}: {'; '.join(motivos)}") for m, (tipo, motivos) in tipos]
    texto = "\n".join(f"{m}: {t}" for m, t in pares)
    dados = {"aba": "Tipos", "pares": pares, "total": len(pares), "nota": tipo_maquina.RESSALVA}
    return [bloco("mensagem", "Tipo provável de cada máquina", texto, **dados)]


def _so_maquina(alvo):
    """O alvo, se for uma máquina só: 192.168.56.0/24 não é."""
    return None if not alvo or re.search(r"/\d+$|,|\d-\d", alvo) else alvo.strip("/").split("/")[0]


def _so_host(alvo):
    """Só o nome ou o IP: http://10.0.0.5/a vira 10.0.0.5."""
    return re.sub(r"^(?:\w+:)?//", "", alvo).split("/")[0].split(":")[0]


def _so_ip(publicos, internos):
    """Bloco para quando a pessoa seleciona só um IP ou uma lista deles."""
    if not publicos:
        return bloco(
            "mensagem",
            "IP interno" if len(internos) == 1 else "IPs internos",
            "Só existe dentro de uma rede local, como a do seu laboratório. Ninguém na internet sabe de quem"
            " ele é.",
        )
    return bloco(
        "mensagem",
        "IP da internet" if len(publicos) == 1 else f"{len(publicos)} IPs da internet",
        'Clique em "IP" para ver de quem é, sem tocar nele.',
    )


def resposta_vazia():
    """Tudo o que o balão pode mostrar, ainda sem nada."""
    return {
        "nivel": None,
        "blocos": [],
        "versoes": [],
        "desconhecidas": [],
        "ferramenta": None,
        "proximos": [],
        "defesa": None,
        "lacuna": False,
        "resumo": "",
        "corrigido": None,
        "leve": None,
        "trilha": None,
        "dominio": None,
        "investigar": None,  # domínio que a pessoa pode investigar com um clique
        "alvo": None,
        "secoes": [],  # (ferramenta, alvo, linhas) de cada resultado
        "comandos": [],  # o comando de cada seção, na mesma ordem. "" se não der para saber
        "sinais": [],  # de cada seção, na mesma ordem: se o scan terminou ou parou no meio (leitor_portas)
        "resultado": False,  # há resultado, e não só comando
        "portas": False,
        "ips": [],  # IPs públicos, que a pessoa pode consultar
        "ips_internos": [],
    }


def explicar(texto, redes=None):
    """Analisa o texto e devolve um dicionário com tudo o que o balão precisa mostrar."""
    texto = segredos.limpar(texto)
    tamanho, texto = len(texto), texto.strip()  # o corte do balão pode cair em uma quebra de linha
    if pagina.parece(texto):
        return _pagina(texto)
    convertido = scan_salvo.converter(texto)
    if convertido != texto:  # no XML, um segredo pode estar escrito com códigos, como &quot;
        texto = segredos.esconder(convertido)[0]
        tamanho = len(texto)
    cortado, texto = tamanho > MAX_LETRAS, texto[:MAX_LETRAS]
    r = resposta_vazia()
    if not texto:
        return r
    texto = re.sub(r"\\\n\s*", " ", texto)  # comando quebrado com barra
    trechos = [[None, []]]  # cada comando com as linhas que vieram depois dele
    for linha in (x.strip()[:MAX_LINHA] for x in texto.split("\n")):
        if RUIDO.search(linha):
            continue
        m = LINHA_CMD.match(linha)
        if m and not (
            linha.endswith("?") or re.match(r"(?:e|é|faz|serve|scan report|complete on)\b", m[4] or "")
        ):
            trechos.append([m[2], []])
        elif PROMPT_CERTO.match(linha):  # um comando que eu não conheço: o resultado dele é outro trecho
            trechos.append([None, []])
        elif linha and not re.match(r"^[┌└]", linha):
            trechos[-1][1].append(linha)
    trechos = [t for t in trechos if t[0] or t[1]]
    if cortado or len(trechos) > MAX_COMANDOS:
        r["blocos"].append(
            bloco(
                "aviso", "Texto grande demais", "Li só o começo. Selecione uma parte menor para ver o resto."
            )
        )
        trechos = trechos[:MAX_COMANDOS]
    varios = len(trechos) > 1 or bool(trechos and trechos[0][0] and trechos[0][1])
    usadas, alvo = {}, None
    # depois de um resultado, um "comando" pode ser texto do alvo: não sugiro outra versão dele, e aviso
    veio_resultado, vistos, conferir = False, set(), ""
    for trecho in trechos:
        cmd, linhas = trecho
        do_arquivo = _comando_do_arquivo(cmd, linhas)
        trecho[1] = linhas = [x for x in linhas if not x.startswith(scan_salvo.DO_ARQUIVO)]
        sinais = leitor_portas.sinais(linhas)
        a = {"usadas": {}, "alvo": None}
        nome, citadas = None, set()
        if cmd:
            citadas = {nome_oficial(Path(t).name) for t in re.split(r"[\s|;&]+", cmd)} - {None}
            a = nmap.explicar_comando(cmd, redes)
            nome = nome_oficial(LINHA_CMD.match(cmd)[3])
            r["nivel"] = maior(r["nivel"], a["nivel"])
            if varios:
                r["blocos"].append(bloco("secao", cmd, alvo=a["alvo"]))
            r["blocos"] += a["blocos"]
            if any(b["tipo"] == "erro" for b in a["blocos"]) and not veio_resultado:
                r["corrigido"] = corrigir_comando(cmd, redes) or r["corrigido"]
            elif (
                not linhas
                and not veio_resultado
                and not any(b["titulo"] == nmap.FORA_DO_ESCOPO for b in a["blocos"])
            ):
                r["leve"] = a["leve"]  # só faz sentido antes de rodar e se o comando estiver certo
            usadas, alvo = a["usadas"], a["alvo"]
            r["alvo"] = alvo
            if veio_resultado and alvo and vistos and _so_host(alvo) not in vistos:
                conferir = alvo
            vistos |= {_so_host(alvo)} if alvo else set()
        for m in [m for x in linhas if (m := NAO_INSTALADO.search(x))]:
            r["blocos"].append(_nao_instalado(m.group(1) or m.group(2)))
            linhas = [x for x in linhas if not NAO_INSTALADO.search(x)]
        veio_resultado = veio_resultado or bool(linhas)
        de_portas = not cmd or citadas & {"nmap", "rustscan", "masscan"}
        scanner = leitor_portas.detectar("\n".join(linhas)) if de_portas else None
        if scanner == "masscan" and nome == "nmap":
            scanner = "nmap"  # o nmap -v também escreve "Discovered open port"
        if scanner and (convertidas := leitor_portas.como_nmap(linhas)):
            extras = mensagens_prontas(scanner, "\n".join(linhas), com_portas=True)
            r["blocos"] += [{**b, "tipo": "dica"} for b in extras]  # dica aparece na primeira tela
            trecho[1] = linhas = convertidas
        if linhas:
            nome = resultados.escolher(nome, linhas, citadas)
            if nome == "nmap" or nome is None:
                blocos, desc, versoes = nmap.explicar_resultado(linhas)
                r["portas"] = r["portas"] or any(b["tipo"] == "porta" and "/" in b["titulo"] for b in blocos)
            else:
                blocos, desc = resultados.explicar_resultado(nome, linhas, a["usadas"], a["alvo"])
                versoes = nmap.achar_versoes("\n".join(linhas))
            avisos, lento = _limitado(cmd, linhas)
            r["blocos"] += avisos
            r["leve"] = lento or r["leve"]
            r["versoes"] += [v for v in versoes if v not in r["versoes"]]
            if blocos:
                nome = nome or "nmap"
                r["nivel"] = maior(r["nivel"], None if cmd else FERRAMENTAS[nome]["nivel"])
                r["blocos"] += blocos
                r["desconhecidas"] += desc
                r["resultado"] = True
            elif cmd:
                r["desconhecidas"] += desc
            elif not versoes:
                r["blocos"] += responder_duvida("\n".join(linhas))
            if nome and blocos:
                r["blocos"] += _tipos(nome, linhas, a["alvo"])
            r["secoes"].append((nome or "nmap", a["alvo"], linhas))
            r["comandos"].append(do_arquivo)
            r["sinais"].append(sinais)
            if nome:
                r["proximos"] += [
                    p for p in sugestoes.proximos(nome, linhas, a["alvo"]) if p not in r["proximos"]
                ]
        for lista, achados in zip(
            ("ips", "ips_internos"), enderecos.achar(nome, linhas, a["alvo"]), strict=True
        ):
            r[lista] += [ip for ip in achados if ip not in r[lista]]
        r["ferramenta"] = (scanner if nome == "nmap" else None) or nome or r["ferramenta"]
    if not r["blocos"] and (r["ips"] or r["ips_internos"]):
        r["blocos"], r["resultado"] = [_so_ip(r["ips"], r["ips_internos"])], True
    if not r["blocos"] and (nome := dominio.sozinho(texto)):
        r["investigar"], r["resultado"] = nome, True
        r["blocos"] = [bloco("mensagem", nome, "É um nome de domínio da internet.")]
    if not r["blocos"] and not r["versoes"]:
        r["blocos"] = [
            bloco(
                "vazio",
                "Ainda não conheço isso",
                "Eu entendo comandos e resultados de: "
                + ", ".join(FERRAMENTAS)
                + '. Também respondo dúvidas simples, como "o que é filtered".',
            )
        ]
        r["lacuna"] = True
    if falta := _o_que_faltou(r, trechos):
        r["blocos"].append(bloco("dica", "Seleção incompleta", falta))
    if r["ferramenta"] and r["nivel"]:
        r["defesa"] = sugestoes.defesa(r["ferramenta"], usadas)
        r["trilha"] = trilha.montar(
            r["ferramenta"], usadas, alvo, "\n".join(trechos[-1][1]), r["blocos"], r["versoes"]
        )
        r["dominio"] = trilha.ler_dados(alvo, "\n".join(trechos[-1][1]), r["ferramenta"]).get("dominio")
        r["investigar"] = dominio.investigavel(r["dominio"])
    r["proximos"] = r["proximos"][:3]
    if conferir:
        texto_aviso = f"O alvo {conferir[:80]} apareceu depois de um resultado. Se não foi você que escreveu"
        texto_aviso += " esse comando, ele pode ser texto do servidor: não use as sugestões."
        r["blocos"].append(bloco("aviso", "Confira o alvo antes de copiar", texto_aviso))
    if any(usa_proxy((cmd or "").split()) for cmd, _ in trechos):
        r["proximos"] = [(t, novo, nivel) for t, c, nivel in r["proximos"] if (novo := pelo_proxy(c))]
        for etapa in r["trilha"]["etapas"] if r["trilha"] else ():
            etapa["comando"] = etapa["comando"] and pelo_proxy(etapa["comando"])
    r["resumo"] = resumir(r["blocos"]) if r["nivel"] else ""
    r["lacuna"] = (
        r["lacuna"]
        or bool(r["desconhecidas"])
        or any(b.get("manual") or b.get("desconhecida") for b in r["blocos"])
    )
    return r
