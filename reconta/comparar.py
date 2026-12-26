"""Compara dois resultados do nmap do mesmo alvo e conta o que mudou.

Os resultados ficam só na memória e somem quando o programa fecha.
"""

import datetime
import re

from comum import BASE, bloco
from nmap import LINHA_PORTA, RAZAO

INICIO = re.compile(r"^Starting Nmap .* at (\d{4}-\d\d-\d\d \d\d:\d\d)", re.M)
ALVO = re.compile(r"^Nmap scan report for (?:\S+ \(([^)]+)\)|(\S+))\s*$", re.M)
ESTADOS = {"open": "aberta", "closed": "fechada", "filtered": "sem resposta clara"}


def ler(texto, alvo=None):
    """Portas de cada máquina: {ip: {"80/tcp": (estado, programa)}}.

    alvo é usado quando a pessoa não selecionou a linha "Nmap scan report".
    """
    maquinas, atual = {}, alvo
    for linha in texto.split("\n"):
        linha = linha.strip()
        if m := ALVO.match(linha):
            atual = m.group(1) or m.group(2)
        elif atual and (m := LINHA_PORTA.match(linha)):
            porta, proto, estado, _, programa = m.groups()
            programa = RAZAO.sub("", programa or "").strip()
            maquinas.setdefault(atual, {})[f"{porta}/{proto}"] = (estado, programa)
    return maquinas


def diferencas(antes, depois):
    """Frases com o que mudou entre dois {porta: (estado, programa)}."""
    frases = []
    for porta in sorted(antes.keys() | depois.keys(), key=lambda p: int(p.split("/")[0])):
        (estado_a, prog_a), (estado_d, prog_d) = antes.get(porta, ("", "")), depois.get(porta, ("", ""))
        if not estado_a:
            frases.append(f"{porta}: apareceu agora, {_estado(estado_d)}.")
        elif not estado_d:
            frases.append(f"{porta}: não aparece mais. Pode ter fechado ou não ter sido testada desta vez.")
        elif estado_a != estado_d:
            frases.append(f"{porta}: estava {_estado(estado_a)} e agora está {_estado(estado_d)}.")
        if prog_a and prog_d and prog_a != prog_d:
            frases.append(f"{porta}: o programa mudou de {prog_a} para {prog_d}.")
    return frases


def _estado(estado):
    return ESTADOS.get(estado, estado) if estado in BASE["estados"] else "sem estado"


class Memoria:
    """Guarda os dois últimos resultados diferentes de cada máquina e protocolo.

    Um scan de UDP não diz nada sobre as portas TCP, por isso cada protocolo só é comparado com ele mesmo.
    """

    def __init__(self):
        self.maquinas = {}  # {(ip, protocolo): [(data, texto, portas)]}

    def registrar(self, texto, alvo=None):
        """Guarda um resultado e devolve um bloco com o que mudou, ou None se não há com o que comparar."""
        data = INICIO.search(texto)
        try:
            data = datetime.datetime.fromisoformat(data.group(1)) if data else None
        except ValueError:  # o arquivo pode trazer uma data que não existe
            data = None
        linhas, comparou = [], False
        novas = ler(texto, alvo)
        por_protocolo = {}
        for ip, todas in novas.items():
            for porta, dados in todas.items():
                por_protocolo.setdefault((ip, porta.partition("/")[2]), {})[porta] = dados
        for (ip, protocolo), portas in por_protocolo.items():
            historico = self.maquinas.setdefault((ip, protocolo), [])
            registro = (data, texto, portas)
            if registro not in historico:
                historico.append(registro)
                if all(h[0] for h in historico):
                    historico.sort(key=lambda h: h[0])  # a pessoa pode clicar primeiro no mais novo
                del historico[:-2]
            if len(historico) == 2:
                comparou = True
                prefixo = f"{ip}, " if len(novas) > 1 else ""
                linhas += [prefixo + frase for frase in diferencas(historico[0][2], historico[1][2])]
        if not comparou:
            return None
        texto = "\n".join(linhas) or "Nada mudou desde o resultado anterior."
        return bloco("mudanca", "O que mudou", texto, total=len(linhas))
