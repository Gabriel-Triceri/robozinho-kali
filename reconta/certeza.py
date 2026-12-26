"""Diz quanto dá para confiar em cada achado, com o que já se sabe e como confirmar sem atacar.

A gravidade diz o tamanho do estrago. A certeza diz se o problema existe mesmo. As duas são separadas.
"""

import re
from dataclasses import dataclass, field

import nmap
from comum import carregar

A_CONSULTAR, PISTA, PROVAVEL, CONFIRMADO = range(4)
NOMES = {
    CONFIRMADO: "Confirmado",
    PROVAVEL: "Provável",
    PISTA: "Pista",
    A_CONSULTAR: "Falta consultar",
}
SIGNIFICADOS = {
    CONFIRMADO: "Apareceu no próprio resultado, ou uma pessoa conferiu.",
    PROVAVEL: "O servidor informou a versão exata, ou o sinal é forte. Falta conferir no servidor.",
    PISTA: "É um palpite, ou a distribuição do sistema pode já ter corrigido.",
    A_CONSULTAR: "As falhas desta versão ainda não foram consultadas.",
}
MARCOU, DESCARTOU = "confirmado", "não se aplica"  # o que a pessoa pode decidir
CONFERIR = carregar("conferir.json")
PALPITE = re.compile(r"^(?:Pode ser|Possível)\b")
PARECE = re.compile(r"^(?:Senha ou chave|Falha apontada)")  # um texto do código que tem cara de senha
DUVIDA = re.compile(r"\b(?:potential|potentially|possible|possibly|likely|may be|might)\b", re.I)
COM_RPM = re.compile(nmap.COM_RPM, re.I)


@dataclass
class Certeza:
    """nivel é um dos quatro acima. sabe são pares (já se sabe?, frase)."""

    nivel: int
    sabe: list = field(default_factory=list)
    confirmar: str = ""  # o que fazer para ter certeza
    comando: str = ""  # para quem cuida do servidor rodar. O Reconta não testa a falha

    @property
    def nome(self):
        """O nome para mostrar."""
        return NOMES[self.nivel]


def do_alerta(titulo, prova):
    """A certeza de algo que apareceu no resultado."""
    if PALPITE.search(titulo):
        nivel = PISTA
    elif PARECE.search(titulo) or any(DUVIDA.search(x) for x in prova):
        nivel = PROVAVEL
    else:
        return Certeza(CONFIRMADO, [(True, "Apareceu no resultado")])
    return Certeza(
        nivel,
        [(True, "Há um sinal no resultado"), (False, "Ninguém conferiu no servidor")],
        "Peça a quem cuida do servidor para conferir.",
    )


def da_versao(v, prova, consultada=True):
    """A certeza de uma conclusão tirada só da versão de um programa.

    prova são as linhas que falam do programa ou do sistema da máquina.
    """
    nome = f"{v['nome']} {v['versao']}"
    sabe = [(True, f"O servidor informou {nome}")]
    if not consultada:
        return Certeza(A_CONSULTAR, [*sabe, (False, "As falhas não foram consultadas")])
    dados, texto, comando = CONFERIR.get(v["nome"], {}), "", ""
    if v["distro"]:
        sabe.append((False, "A distribuição pode já ter corrigido sem mudar a versão"))
        rpm = any(COM_RPM.search(x) for x in prova)
        if pacote := dados.get("rpm" if rpm else "deb"):
            comando = f"rpm -q {pacote}" if rpm else f"dpkg -l '{pacote}'" if "*" in pacote else ""
            comando = comando or f"dpkg -l {pacote}"
            texto = "Peça a quem cuida do servidor a versão do pacote, e compare com os avisos de segurança"
            texto += " da distribuição:"
    elif "." in v["versao"]:
        sabe.append((True, "Nenhum sinal de pacote de distribuição"))
    else:
        sabe.append((False, "A versão está incompleta"))
    if not texto:
        comando = dados.get("comando", "")
        texto = dados.get("texto") or "Peça a quem cuida do servidor para conferir a versão"
        texto += ":" if comando else "" if texto.endswith(".") else "."
    sabe.append((False, "Ninguém conferiu no servidor"))
    provavel = "." in v["versao"] and not v["distro"]
    return Certeza(PROVAVEL if provavel else PISTA, sabe, texto, comando)


def depois_da_decisao(certeza, decisao):
    """A certeza de um achado que a pessoa marcou."""
    if decisao != MARCOU:
        return certeza
    ja_sabia = [(True, frase) for sim, frase in certeza.sabe if sim]
    return Certeza(CONFIRMADO, [*ja_sabia, (True, "Confirmado por você")])
