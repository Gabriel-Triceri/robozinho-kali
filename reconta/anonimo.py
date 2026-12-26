"""Escreve um resultado sem endereços nem nomes, para a pessoa pedir ajuda sem expor ninguém.

Não troca palavras no texto original, porque sempre sobraria alguma. Escreve um texto novo, só com dados
de listas conhecidas: tipo de ferramenta, porta, estado, serviço e programas que o Reconta conhece.
"""

import re
import shlex

import comando_nmap
import investigacao
import mapa_rede
import nmap
import por_servico
import tipo_maquina
from comum import BASE, FERRAMENTAS, carregar, nome_oficial
from motor import LINHA_CMD

ALVO, PORTAS = "ALVO", "PORTAS"  # o que fica no lugar do endereço e de uma lista que não dá para mostrar
MAX_MAQUINAS, MAX_PORTAS, MAX_COMANDOS = 40, 30, 5
DUVIDA = "Minha dúvida: "
TIPOS = {regra["tipo"] for regra in tipo_maquina.DADOS["regras"]}
TIPOS |= {f"Pode ser: {t[0].lower()}{t[1:]}" for t in TIPOS}
SCRIPTS = {*carregar("scripts.json"), *nmap.SCRIPTS_FORA}
SCRIPTS |= {"default", "safe", "discovery", "version", "auth", "broadcast"}  # grupos do próprio nmap
RITMOS = ("paranoid", "sneaky", "polite", "normal", "aggressive", "insane")  # -T0 a -T5
LISTA = re.compile(r"[0-9TUSP:,-]{1,120}")
NUMERO = re.compile(r"[0-9]{1,6}(?:ms|s|m|h)?")
VALOR_PORTAS = {"portas", "porta"}  # como ferramentas.json e conhecimento.json chamam cada valor
VALOR_NUMERO = {"nível", "quantidade", "pacotes", "tentativas", "tempo", "vezes", "segundos"}


def para_ajuda(r):
    """O texto para mandar a um colega, ou "" se não houver o que contar."""
    maquinas = _maquinas(r)
    if not maquinas:
        return ""
    partes = ["\n".join(["Preciso de ajuda com este resultado.", *_comandos(r)])]
    partes += [_maquina(*m) for m in maquinas[:MAX_MAQUINAS]]
    if sobra := len(maquinas[MAX_MAQUINAS:]):
        partes.append(f"e mais {sobra} máquina{'s' if sobra > 1 else ''}")
    if por_servico.cortado(r):
        partes.append("O resultado era grande demais. Só o começo foi lido.")
    return "\n\n".join([*partes, DUVIDA])


# ---- Máquinas ----


def _maquinas(r):
    """[(título, tipo, {porta: bloco}, olhou as portas)]. Com um mapa, os números são os do desenho."""
    portas = por_servico.portas_por_maquina(r)
    sem_dono = portas.pop(investigacao.SEM_ALVO, {})
    if mapa := r.get("mapa"):
        rotulos = mapa_rede.rotulos(mapa, esconder=True)
        achadas = []
        for no in mapa.nos:  # o mapa só guarda as abertas, e já sabe quais fecharam depois
            outras = {p: b for p, b in portas.get(no.endereco, {}).items() if b["estado"] != "open"}
            juntas = {**outras, **no.portas}
            achadas.append((rotulos[no.endereco], no.tipo, juntas, no.viu_portas))
        achadas.sort(key=lambda m: int(re.sub(r"\D", "", m[0]) or 0))
    else:
        tipo = _tipo_da_unica(r) if len(portas) < 2 else ""
        achadas = [(f"Máquina {i}", tipo, p, True) for i, p in enumerate(portas.values(), 1)]
        if sem_dono and not achadas:
            return [("Máquina 1", tipo, sem_dono, True)]
    return achadas + ([("Portas sem máquina certa", "", sem_dono, True)] if sem_dono else [])


def _tipo_da_unica(r):
    """O tipo que o motor supôs, quando o resultado é de uma máquina só."""
    titulos = [b["titulo"].removeprefix("Parece: ") for b in r["blocos"] if b["tipo"] == "dica"]
    return next((t for t in reversed(titulos) if t in TIPOS), "")


def _maquina(titulo, tipo, portas, viu):
    """O trecho de uma máquina."""
    linhas = [titulo]
    if tipo in TIPOS:
        linhas.append(tipo if tipo.startswith("Pode") else f"Parece: {tipo}")
    abertas = [linha for porta, b in portas.items() if b["estado"] == "open" and (linha := _porta(porta, b))]
    nenhuma = "Nenhuma porta aberta vista." if viu else "As portas não foram olhadas."
    linhas += abertas[:MAX_PORTAS] or [nenhuma]
    if sobra := len(abertas[MAX_PORTAS:]):
        linhas.append(f"e mais {sobra} porta{'s' if sobra > 1 else ''}")
    estados = [b["estado"] for b in portas.values()]
    outros = [f"{n} {e}" for e in BASE["estados"] if e != "open" and (n := estados.count(e))]
    if outros:
        linhas.append(f"Portas em outros estados: {', '.join(outros)}")
    return "\n".join(linhas)


def _porta(porta, b):
    """ "445/tcp aberta, SMB, Samba 4.17.12", ou "" se o número da porta não existir."""
    numero, _, protocolo = porta.partition("/")
    if len(numero) > 5 or int(numero) > 65535 or protocolo not in comando_nmap.PROTOCOLOS:
        return ""
    partes = [f"{int(numero)}/{protocolo} aberta", _servico(b)]
    if por_servico.programa(b):
        # só vale o nome e a versão que saem da lista: o texto do programa é escrito pelo alvo
        partes.append(" ".join(por_servico.programa_conhecido(b["servico"]) or ["outro programa"]))
    return ", ".join(partes)


def _servico(b):
    """O nome curto do serviço, se ele estiver nas listas. O nome também vem do arquivo."""
    nome = (b.get("nome_servico") or "").rstrip("?")
    if nome in ("", "unknown", "tcpwrapped"):
        return "serviço não identificado"
    curto = mapa_rede.servico_conhecido(b)
    if not curto:
        return "outro serviço"
    return f"{curto[:-1]} (palpite)" if curto.endswith("?") else curto


# ---- Comandos ----


def _comandos(r):
    """As linhas com os comandos que a pessoa selecionou, já reduzidos."""
    digitados = [b["titulo"] for b in r["blocos"] if b["tipo"] == "secao"]
    prontos = list(dict.fromkeys(filter(None, map(_comando, digitados))))
    linhas = [f"Comando: {c}" for c in prontos[:MAX_COMANDOS]]
    if sobra := len(prontos[MAX_COMANDOS:]):
        linhas.append(f"e mais {sobra} comando{'s' if sobra > 1 else ''}")
    return linhas


def _comando(texto):
    """A ferramenta e as opções conhecidas, ou "" se não for um comando."""
    m = LINHA_CMD.match(texto)
    if not m:
        return ""
    toks = []
    for tok in comando_nmap.separar(m[4] or ""):
        if re.search(r"[|;&<>]", tok):  # daqui em diante é outro programa ou um arquivo
            break
        toks.append(tok)
    nome = nome_oficial(m[3])
    opcoes = _do_nmap(toks) if nome == "nmap" else _de_outra(nome, toks)
    return " ".join([nome, *opcoes, ALVO])


def _do_nmap(toks):
    """As opções do nmap que estão na lista do Reconta."""
    lido = comando_nmap.ler(shlex.join(["nmap", *toks]))
    soltas = [f"-s{letra}" for letra in sorted(lido.letras)]
    achadas = [(o, "") for o in soltas]
    achadas += [(o[:3], o[3:]) if o.startswith("-P") else (o, "") for o in sorted(lido.descoberta)]
    prontas = []
    for opcao, valor in [*achadas, *lido.opcoes.items()]:
        dados = nmap.OPCOES.get(opcao)
        if dados is None:
            continue
        if opcao == "-T":
            valor = str(RITMOS.index(valor.lower())) if valor.lower() in RITMOS else valor
            prontas.append(f"-T{valor}")
        elif opcao in ("-PS", "-PA", "-PU"):
            prontas.append(opcao + (_valor("portas", valor) if valor else ""))
        elif opcao == "--script":
            conhecidos = [s for s in valor.split(",") if s in SCRIPTS]
            prontas += [f"--script {','.join(conhecidos)}"] if conhecidos else []
        else:
            prontas += _escrita(opcao, dados, valor)
    return prontas


def _de_outra(nome, toks):
    """As opções conhecidas de outra ferramenta. O que vem sem opção é o alvo, e fica de fora."""
    opcoes = FERRAMENTAS[nome].get("opcoes", {})
    apelidos = {a: o for o, dados in opcoes.items() for a in dados.get("apelidos", [])}
    prontas, resto = [], iter(toks)
    for tok in resto:
        if tok == "--":  # no rustscan, o que vem depois é para o nmap
            return [*prontas, "--", *_do_nmap(list(resto))] if nome == "rustscan" else prontas
        opcao, _, valor = tok.partition("=")
        if re.match(r"-p[0-9]", tok):  # colado, como em -p80,443
            opcao, valor = "-p", tok[2:]
        opcao = apelidos.get(opcao, opcao)
        if dados := opcoes.get(opcao):
            if "valor" in dados and not valor:
                valor = next(resto, "")
            prontas += _escrita(opcao, dados, valor)
    return prontas


def _escrita(opcao, dados, valor):
    """[opção com o valor], ou [] se o valor não for um número nem uma lista de portas."""
    if "valor" not in dados:
        return [opcao]
    valor = "" if dados.get("alvo") else _valor(dados["valor"], valor)
    meio = "" if valor == "-" else "=" if opcao.startswith("+") else " "  # -p-, +time=2 e -p 80
    return [f"{opcao}{meio}{valor}"] if valor else []


def _valor(tipo, valor):
    """O valor de uma opção, se ele for só números. Uma lista de portas estranha vira PORTAS."""
    certa = LISTA.fullmatch(valor) and comando_nmap.mascara(valor)[1]
    certa = certa and all(int(n) <= 65535 for n in re.findall(r"[0-9]+", valor))
    if tipo in VALOR_PORTAS:
        return valor if certa else PORTAS
    if tipo == "faixa":
        return valor if certa else ""
    return valor if tipo in VALOR_NUMERO and NUMERO.fullmatch(valor) else ""
