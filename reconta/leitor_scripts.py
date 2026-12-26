"""Explica as respostas dos scripts do nmap (-sC ou --script), que são as linhas com |.

Os textos ficam em dados/scripts.json. Cada script pode ter:
- dado: trecho que vale mostrar da resposta. Sem ele, mostra a primeira linha;
- alerta: quando combina com a resposta, o resultado merece atenção e aparece na lista "Merece atenção".
"""

import re

from comum import bloco, carregar

SCRIPTS = carregar("scripts.json")
CABECALHO = re.compile(r"^\|[ _]([a-z][a-z0-9]*(?:[-.][a-z0-9]+)*):(?: (.*)|)$")
MAX_DADOS = 6
MAX_LETRAS = 160

SEM_RESPOSTA = re.compile(r"ERROR\b|false$", re.I)
APONTOU = re.compile(r"^State: (?:LIKELY )?VULNERABLE\b.*")


def separar(linhas):
    """Agrupa as linhas de cada script: [(nome, [linhas da resposta])]."""
    grupos = []
    for linha in linhas:
        m = CABECALHO.match(linha)
        if m and (m.group(1) in SCRIPTS or "-" in m.group(1)):
            grupos.append((m.group(1), [m.group(2) or ""]))
        elif grupos:
            grupos[-1][1].append(re.sub(r"^\|_?\s*", "", linha))
    return [(nome, [r.strip() for r in resposta if r.strip()]) for nome, resposta in grupos]


def _dados(script, resposta):
    """Trechos da resposta que valem ser mostrados, sem repetir."""
    if "dado" not in script:
        return resposta[:1]
    achados = [m.group(m.lastindex or 0) for r in resposta for m in re.finditer(script["dado"], r)]
    return list(dict.fromkeys(achados))[:MAX_DADOS]


def _falha_apontada(nome, resposta, porta):
    """Alerta para o script que diz, com as palavras do nmap, que a máquina tem uma falha."""
    estado = next((m for x in resposta if (m := APONTOU.search(x))), None)
    if not estado:
        return None
    falha = next((x for x in resposta if x != "VULNERABLE:" and not APONTOU.search(x)), nome)
    texto = f"O script {nome} do nmap disse que a máquina parece ter esta falha." + _mostrar([falha])
    texto += "\nAtenção: Scripts podem errar. Confirme antes de concluir."
    texto += "\nComo corrigir: aplique a atualização do fabricante para esta falha."
    prova = [falha, estado[0]]
    return bloco("alerta", f"Falha apontada: {nome}", texto, porta=porta, grau="alta", prova=prova)


def explicar(linhas, porta=""):
    """Um bloco por script. porta é onde ele rodou, como "80/tcp", ou "" se foi na máquina toda."""
    blocos = []
    for nome, resposta in separar(linhas):
        if resposta and SEM_RESPOSTA.match(resposta[0]):
            texto = "O script deu erro ou não achou nada. Isso não diz se há problema."
            blocos.append(bloco("script", f"{nome}: sem resposta", texto, porta=porta))
            continue
        if falha := _falha_apontada(nome, resposta, porta):
            blocos.append(falha)
            continue
        script = SCRIPTS.get(nome)
        if not script:
            texto = "Ainda não tenho explicação em português para este script."
            blocos.append(bloco("script", nome, texto + _mostrar(resposta[:2]), porta=porta))
            continue
        alerta = "alerta" in script and re.search(script["alerta"], "\n".join(resposta))
        texto = script["texto"] + _mostrar(_dados(script, resposta))
        for campo, rotulo in (("atencao", "Atenção"), ("corrigir", "Como corrigir")):
            if campo in script and (alerta or "alerta" not in script):
                texto += f"\n{rotulo}: {script[campo]}"
        titulo = script["titulo"] + (f" (porta {porta.split('/')[0]})" if porta else "")
        blocos.append(bloco("alerta" if alerta else "script", titulo, texto, porta=porta))
    return blocos


def _mostrar(dados):
    """Linha "Resposta: …" com os dados, cortada se for longa demais."""
    texto = "; ".join(dados)
    if not texto:
        return ""
    return "\nResposta: " + (texto[:MAX_LETRAS] + "…" if len(texto) > MAX_LETRAS else texto)
