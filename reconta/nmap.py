"""Explica comandos e resultados do nmap. Não usa a rede e não executa nenhum comando do usuário."""

import ipaddress
import re
import shlex
from pathlib import Path

import comandos
import leitor_scripts
import manual
import regras_nmap
import ritmo
import servicos
import terminal
from comum import BASE, FERRAMENTAS, bloco, maior, nome_oficial, redes_da_maquina

OPCOES = BASE["opcoes"]
COM_RPM = r"\.el\d|\.fc\d|\.amzn|red ?hat|centos|fedora|rocky|alma ?linux|amazon linux|suse|oracle linux"
DISTRO = re.compile(rf"ubuntu|debian|raspbian|deb\d|alpine|gentoo|{COM_RPM}", re.I)
SCRIPTS_FORA = {"vuln", "exploit", "brute", "dos", "intrusive", "fuzzer", "malware", "external", "all"}
FORA_DO_ESCOPO = "Isso passa do reconhecimento"
SO_PORTAS = {"-p", "-p-", "-F", "--top-ports", "-sV", "-sC", "-O", "-A", "--open"}
TRACOS = dict.fromkeys(map(ord, "‐‑‒–−"), "-") | {ord("—"): "--"}
LINHA_PORTA = re.compile(
    r"^(\d+)/(tcp|udp|sctp)\s+(open\|filtered|closed\|filtered|open|closed|filtered|unfiltered)\b\s*(\S+)?\s*(.*)$"
)
RAZAO = re.compile(r"^(?:" + "|".join(BASE["razoes"]) + r")(?: ttl \d+)?(?:\s+|$)")


def achar_opcao(tok):
    """Devolve [(opção, valor colado ou None)], ou None se for desconhecida."""
    if tok in regras_nmap.NOMES_ANTIGOS:
        return [(regras_nmap.NOMES_ANTIGOS[tok], None)]
    if tok in OPCOES:
        return [(tok, None)]
    if "=" in tok:
        nome, valor = tok.split("=", 1)
        nome = nome if nome.startswith("--") else "-" + nome
        if OPCOES.get(nome, {}).get("valor"):
            return [(nome, valor)]
    if not tok.startswith("--") and "-" + tok in OPCOES:  # o nmap aceita -script como --script
        return [("-" + tok, None)]
    if re.fullmatch(r"-v+|-v\d", tok):
        return [("-vv", None)]
    if re.fullmatch(r"-d+|-d\d", tok):
        return [("-d", None)]
    if re.fullmatch(r"-s[A-Za-z]{2,}", tok) and all(f"-s{c}" in OPCOES for c in tok[2:]):
        return [(f"-s{c}", None) for c in tok[2:]]  # -sSCV = -sS -sC -sV
    for nome in sorted(OPCOES, key=len, reverse=True):
        if OPCOES[nome].get("colado") and tok.startswith(nome) and len(tok) > len(nome):
            return [(nome, tok[len(nome) :])]
    return None


def _ver_alvo(alvo, redes):
    """Explica um alvo e devolve (bloco da parte, [avisos])."""
    if "://" in alvo:
        return bloco("parte", alvo, "Endereço de site"), [
            bloco("erro", "O nmap não aceita http://", f"Use só o nome: {alvo.split('://')[1].split('/')[0]}")
        ]
    if re.search(r"[<>\[\]{}]|^(ip|alvo|target|IP|ALVO|TARGET)$", alvo):
        return bloco("parte", alvo, "Lugar onde vai o endereço do alvo"), [
            bloco(
                "erro",
                "Troque pelo IP de verdade",
                f'"{alvo}" é só um exemplo. Coloque o IP da sua máquina de laboratório.',
            )
        ]
    if re.fullmatch(r"[\d.]+", alvo):
        partes = alvo.split(".")
        if len(partes) != 4 or any(not p or int(p) > 255 for p in partes):
            return bloco("parte", alvo, "Endereço IP inválido"), [
                bloco(
                    "erro",
                    "Este IP está escrito errado",
                    "Um IP tem 4 números, de 0 a 255, separados por pontos.",
                )
            ]
    rede, texto = None, f"O alvo: {alvo}"
    try:
        # o nmap aceita zeros à esquerda, como 192.168.056.001
        numerico = re.fullmatch(r"[\d.]+(?:/\d+)?", alvo)
        rede = ipaddress.ip_network(re.sub(r"\b0+(?=\d)", "", alvo) if numerico else alvo, strict=False)
        n = rede.num_addresses
        texto = (
            "O alvo: uma única máquina"
            if n == 1
            else f"O alvo: uma rede com {n:,} endereços".replace(",", ".")
        )
    except ValueError:
        if re.fullmatch(r"[\d.,*-]+", alvo) and alvo.count(".") == 3:
            if not regras_nmap.faixa_valida(alvo):
                return bloco("parte", alvo, "Faixa inválida"), [
                    bloco(
                        "erro",
                        "Esta faixa está escrita errada",
                        "Use números de 0 a 255, do menor para o maior, como em 192.168.56.1-50.",
                    )
                ]
            texto = "O alvo: uma faixa de endereços"
            ini = ".".join("0" if p == "*" else re.split("[-,]", p)[0] or "0" for p in alvo.split("."))
            try:
                rede = ipaddress.ip_network(ini)
            except ValueError:
                pass
        elif re.search(r"/\d+$", alvo) and re.match(r"[\d.]+/", alvo):
            return bloco("parte", alvo, "Rede inválida"), [
                bloco("erro", "Esta rede está escrita errado", "Exemplo certo: 192.168.56.0/24")
            ]
        else:
            texto = "O alvo, indicado pelo nome"
    parte, avisos = bloco("parte", alvo, texto), []
    if rede is None:
        if alvo.lower() == "localhost":
            avisos.append(bloco("info", "Alvo: sua própria máquina", "É seguro para praticar."))
        elif alvo.lower() == "scanme.nmap.org":
            avisos.append(
                bloco(
                    "info",
                    "Alvo de treino do projeto Nmap",
                    "Eles permitem varreduras leves. Não exagere na quantidade.",
                )
            )
        else:
            avisos.append(
                bloco(
                    "aviso",
                    "Este alvo é seu?",
                    "Continue só se for seu ou se você tiver autorização por escrito.",
                )
            )
        return parte, avisos
    if rede.is_loopback:
        avisos.append(bloco("info", "Alvo: sua própria máquina", "É seguro para praticar."))
    elif rede.version == 4 and any(rede.num_addresses == 1 and i.ip == rede.network_address for i in redes):
        avisos.append(
            bloco(
                "info",
                "Alvo: esta própria VM",
                "Este IP é do seu Kali. Se queria outra máquina, confira o endereço.",
            )
        )
    elif rede.version == 4 and rede.prefixlen >= 8 and any(i.network.overlaps(rede) for i in redes):
        avisos.append(
            bloco("info", "Alvo na mesma rede da VM", "Confirme que essa máquina é do seu laboratório.")
        )
    elif rede.is_private and rede.prefixlen >= 8:
        minhas = ", ".join(str(i.network) for i in redes)
        avisos.append(
            bloco(
                "aviso",
                "Este IP está fora da rede da sua VM",
                (f"Sua VM está em: {minhas}. " if minhas else "")
                + "Confira se digitou certo. Se for uma rede de VPN ou outra sub-rede do laboratório, tudo"
                " bem.",
            )
        )
    else:
        avisos.append(
            bloco(
                "aviso",
                "Este IP é da internet",
                "Continue só se o alvo for seu ou se você tiver autorização por escrito.",
            )
        )
    return parte, avisos


def explicar_comando(linha, redes=None):
    """Devolve nivel, blocos, ferramenta, usadas e alvo."""
    redes = redes_da_maquina() if redes is None else redes
    problemas = []
    corrigida = linha.translate(TRACOS)
    if corrigida != linha:
        problemas.append(
            bloco(
                "erro",
                "O traço está errado",
                "Um traço do comando foi trocado por outro parecido, o que acontece ao copiar "
                "de PDF ou site. Digite de novo com o traço do teclado (-).",
            )
        )
    try:
        lex = shlex.shlex(corrigida, posix=True, punctuation_chars="|;<>&")
        lex.whitespace_split, lex.commenters = True, ""
        toks = list(lex)
    except ValueError:
        return {
            "nivel": None,
            "blocos": [bloco("erro", "Aspas sem fechar", "Há uma aspa aberta que não foi fechada.")],
            "usadas": {},
            "alvo": None,
            "leve": None,
        }
    # <alvo> é um exemplo comum em aulas; não confundir com redirecionamento
    juntos = []
    for t in toks:
        if juntos and juntos[-1].startswith("<") and not juntos[-1].endswith(">"):
            juntos[-1] += (" " if juntos[-1] != "<" and t != ">" else "") + t
        else:
            juntos.append(t)
    comentario = next((i for i, t in enumerate(juntos) if t.startswith("#")), len(juntos))
    comandos_da_linha = terminal.dividir(juntos[:comentario])
    # o comando principal é o primeiro com uma ferramenta conhecida
    conhecido = [any(nome_oficial(Path(t).name) for t in c[1]) for c in comandos_da_linha]
    principal = conhecido.index(True) if True in conhecido else 0
    r = None
    for n, (operador, partes_do_comando, desvios) in enumerate(comandos_da_linha):
        if conhecido[n] or n == principal:
            novo = _explicar_um(partes_do_comando, redes)
            if operador == "|":  # o alvo pode vir do comando anterior
                novo["blocos"] = [b for b in novo["blocos"] if b["titulo"] != "Faltou o alvo"]
            if operador:
                primeira = next((i for i, b in enumerate(novo["blocos"]) if b["tipo"] == "parte"), 0)
                novo["blocos"].insert(primeira, terminal.explicar_operador(operador))
            r = _juntar(r, novo) if r else novo
        else:
            extras = terminal.explicar_programa(operador, partes_do_comando)
            r = r or {"nivel": None, "blocos": [], "usadas": {}, "alvo": None, "leve": None}
            r["blocos"] += extras
        r["blocos"] += [terminal.explicar_desvio(*d) for d in desvios]
    if len(comandos_da_linha) > 1 or comandos_da_linha[0][2]:
        r["leve"] = None  # não descartar em silêncio o que vem depois de | ou >
        for b in r["blocos"]:
            if b.get("inteiro"):
                del b["comando"]
    r["blocos"] = _sem_repetir(problemas + r["blocos"])
    if any(b["tipo"] == "erro" for b in r["blocos"]):
        r["blocos"] = [b for b in r["blocos"] if b["tipo"] != "ok"]
    return r


def _sem_repetir(blocos):
    """Tira avisos iguais, que aparecem quando há mais de um alvo. As partes ficam todas."""
    vistos, unicos = set(), []
    for b in blocos:
        chave = (b["titulo"], b["texto"])
        if b["tipo"] == "parte" or chave not in vistos:
            unicos.append(b)
        vistos.add(chave)
    return unicos


def _juntar(antes, novo):
    """Junta a explicação de dois comandos da mesma linha. Vale o nível de contato mais alto."""
    vistos = [b["titulo"] for b in antes["blocos"] if b["tipo"] != "parte"]
    antes["blocos"] += [b for b in novo["blocos"] if b["titulo"] not in vistos]
    antes["nivel"] = maior(antes["nivel"], novo["nivel"])
    antes["usadas"] = antes["usadas"] or novo["usadas"]
    antes["alvo"] = antes["alvo"] or novo["alvo"]
    return antes


def _explicar_um(toks, redes):
    """Explica um comando só, sem | nem &&. Devolve nivel, blocos, usadas, alvo e leve."""
    inicio = next((i for i, t in enumerate(toks) if nome_oficial(Path(t).name)), None)
    if inicio is None:
        cabeca, nome, toks = ["nmap"], "nmap", []
    else:
        cabeca, nome, toks = toks[: inicio + 1], nome_oficial(Path(toks[inicio]).name), toks[inicio + 1 :]
    if nome == "nmap":
        r = _explicar_nmap(cabeca, toks, redes)
    else:
        fim = toks.index("--") if FERRAMENTAS[nome].get("repassa") and "--" in toks else len(toks)
        r = comandos.explicar_comando(nome, cabeca, toks[:fim], lambda a: _ver_alvo(a, redes))
        if toks[fim:]:
            r = _com_opcoes_do_nmap(r, toks[fim + 1 :], redes)
    primeira = next((i for i, b in enumerate(r["blocos"]) if b["tipo"] == "parte"), 0)
    dns = bool(FERRAMENTAS[nome].get("dns"))
    antes = terminal.explicar_prefixos(cabeca[:-1])
    if r["nivel"]:  # um pedido de ajuda não usa a rede
        antes = terminal.avisar_proxy(cabeca[:-1], nome, r["usadas"], dns) + antes
    r["blocos"][primeira:primeira] = antes
    return r


def _com_opcoes_do_nmap(r, toks, redes):
    """Junta à explicação do rustscan as opções que ele repassa ao nmap, escritas depois de --."""
    do_nmap = _explicar_nmap(["nmap"], toks, redes)
    novos = [
        b for b in do_nmap["blocos"] if b["tipo"] != "ok" and b["titulo"] not in ("Faltou o alvo", "nmap")
    ]
    r["blocos"].append(bloco("parte", "--", "O que vem depois vai para o nmap, só nas portas abertas."))
    r["blocos"] = [b for b in novos if b["tipo"] != "parte"] + r["blocos"]
    r["blocos"] += [b for b in novos if b["tipo"] == "parte"]
    return {**r, "usadas": {**do_nmap["usadas"], **r["usadas"]}, "leve": None}


def _explicar_nmap(cabeca, toks, redes):
    """Explica um comando do nmap. cabeca vai até o nome do programa; toks é o que vem depois."""
    problemas = []
    partes = [bloco("parte", "nmap", "Programa que descobre máquinas, portas e serviços na rede.")]
    usadas, alvos, avisos, itens, i = {}, [], [], [], 0
    while i < len(toks):
        tok, comeco = toks[i], i
        i += 1
        if not tok.startswith("-") or tok == "-":
            alvos.append(tok)
            continue
        achadas = achar_opcao(tok)
        if not achadas:
            b = comandos.opcao_desconhecida("nmap", tok)
            if manual.pede_valor("nmap", tok) and i < len(toks) and not toks[i].startswith("-"):
                b["titulo"] += f" {toks[i]}"
                i += 1
            partes.append(b)
            similar = [o for o in OPCOES if o.lower() == tok.lower()] if b.get("desconhecida") else []
            if similar:
                problemas.append(
                    bloco(
                        "erro",
                        f"{tok} não existe",
                        f"Você quis dizer {similar[0]}? Maiúsculas fazem diferença.",
                    )
                )
            continue
        for nome, valor in achadas:
            op, texto, rotulo = OPCOES[nome], OPCOES[nome]["texto"], nome
            if op.get("valor") and valor is None:
                if i < len(toks) and not (toks[i].startswith("-") and len(toks[i]) > 1 and nome != "-p"):
                    valor = toks[i]
                    i += 1
                else:
                    problemas.append(
                        bloco("erro", f"Faltou o valor de {nome}", f"Depois de {nome} vem: {op['valor']}.")
                    )
            if nome == "-T":
                valor = regras_nmap.normalizar_ritmo(valor)
            if len(achadas) == 1:
                rotulo = tok if tok != nome and "=" not in tok else nome
            if valor is not None and rotulo == nome:
                rotulo = f"{nome} {valor}"
            if valor is not None and op.get("valores"):
                texto += " " + op["valores"].get(valor, "Este valor não existe.")
            usadas[nome] = valor
            partes.append(bloco("parte", rotulo, texto))
            if op.get("aviso"):
                avisos.append(bloco("aviso", f"Atenção com {nome}", op["aviso"]))
            avisos += comandos.aviso_versao("nmap", nome)
            if op.get("erro"):
                problemas.append(bloco("erro", f"Não use {nome}", op["erro"]))
        itens.append(([n for n, _ in achadas], toks[comeco:i]))
    ajuda = any(OPCOES[o].get("ajuda") for o in usadas)
    for a in alvos:
        parte, av = _ver_alvo(a, redes)
        partes.append(parte)
        for b in av:
            (problemas if b["tipo"] == "erro" else avisos).append(b)

    if not ajuda and not alvos and not any(OPCOES[o].get("alvo") for o in usadas):
        dica = ""
        if usadas.get("-p") and "." in usadas["-p"]:
            dica = " Parece que o IP foi lido como se fosse a porta: coloque as portas logo depois de -p."
        problemas.append(
            bloco("erro", "Faltou o alvo", "O nmap não sabe o que varrer. Coloque o IP no final." + dica)
        )
    if not ajuda:
        problemas += regras_nmap.conferir(usadas, itens, alvos)
    if "-sn" in usadas or "-sL" in usadas:
        base = "-sn" if "-sn" in usadas else "-sL"
        conflito = sorted(SO_PORTAS & usadas.keys())
        if conflito:
            problemas.append(
                bloco(
                    "erro",
                    f"{base} não combina com {', '.join(conflito)}",
                    f"{base} desliga a varredura de portas. Se você quer ver portas, tire {base}.",
                )
            )
    if usadas.get("--script"):
        fora = SCRIPTS_FORA & set(re.split(r"[^\w-]+", re.sub(r"\bnot\s+[\w-]+", "", usadas["--script"])))
        if fora:
            avisos.insert(
                0,
                bloco(
                    "aviso",
                    FORA_DO_ESCOPO,
                    f'A categoria "{", ".join(sorted(fora))}" pode testar ou explorar falhas, ou atrapalhar'
                    " o serviço. Só com autorização que inclua isso.",
                ),
            )
    root = [o for o in usadas if OPCOES[o].get("root")]
    if root and "sudo" not in cabeca:
        avisos.append(
            bloco(
                "info",
                "Pode pedir administrador",
                f"{', '.join(root)} usa recursos de administrador. Se der erro, rode com sudo.",
            )
        )

    lentos, leve = ([], None) if ajuda else ritmo.avaliar_nmap(cabeca, usadas, itens, alvos)
    avisos = lentos + avisos
    nivel = None if ajuda else ("leve" if "-sL" in usadas else "ativo")
    if not problemas and not ajuda:
        problemas = [comandos.tudo_certo(partes)]
    return {
        "nivel": nivel,
        "blocos": problemas + avisos + comandos.aviso_instalacao("nmap") + partes,
        "usadas": usadas,
        "alvo": alvos[0] if alvos else None,
        "leve": leve,
    }


def achar_versoes(texto):
    """Tecnologias com versão que sabemos consultar, sem repetir."""
    achadas, vistos = [], set()
    for p in BASE["produtos"]:
        for m in re.finditer(p["padrao"], texto):
            versao = next(g for g in m.groups() if g)
            chave = (p["nome"], versao)
            if chave in vistos:
                continue
            vistos.add(chave)
            fim = texto.find("\n", m.end())
            linha = texto[texto.rfind("\n", 0, m.start()) + 1 : fim if fim >= 0 else len(texto)]
            achadas.append(
                {
                    "nome": p["nome"],
                    "versao": versao,
                    "cpe": p["cpe"],
                    "distro": bool(DISTRO.search(linha)),
                }
            )
    return achadas


def explicar_resultado(linhas):
    """Explica um resultado do nmap. Devolve (blocos, linhas desconhecidas, versões)."""
    blocos, desconhecidas, vistas = [], [], set()
    tudo = "\n".join(linhas)
    tentou = servicos.ja_usou_sv(tudo)
    scripts, porta_atual = [], ""  # linhas com |, que pertencem à porta logo acima

    def fechar_scripts():
        blocos.extend(leitor_scripts.explicar(scripts, porta_atual))
        scripts.clear()

    for bruta in linhas:
        linha = bruta.strip()
        if linha.startswith("|"):
            scripts.append(linha)
            continue
        fechar_scripts()
        if linha.startswith("Host script results"):
            porta_atual = ""
        if m := re.match(r"Nmap scan report for (.+)", linha):
            blocos.append(bloco("secao", f"Resultado de {m.group(1)}"))
            continue
        if m := LINHA_PORTA.match(linha):
            porta, proto, estado, serv, versao = m.groups()
            porta_atual = f"{porta}/{proto}"
            razao = RAZAO.match(versao or "")
            versao = RAZAO.sub("", versao or "").strip()
            e = BASE["estados"][estado]
            serv = serv or ""
            frase, passo_do_servico = servicos.explicar(serv, versao, estado, tentou)
            texto = f"{e['significa']}\n{frase}"
            if versao:
                texto += f"\nPrograma: {versao}"
            if razao:
                motivo = razao.group().split()[0]
                texto += f"\nMotivo ({motivo}): {BASE['razoes'][motivo]}"
            passo = passo_do_servico or e["passo"]
            if estado == "open" and versao:
                passo = (
                    'Veja em "Falhas conhecidas" se esta versão tem problema.'
                    if achar_versoes(versao)
                    else "Anote o programa e a versão."
                )
            if razao:  # o motivo já está na tela: não mandar usar --reason de novo
                passo = passo.replace(" A opção --reason mostra o motivo.", "")
            texto += f"\nAtenção: {e['atencao']}\nPróximo passo: {passo}"
            palpite = "" if versao or tentou or not serv else "?"  # sem -sV, o nome vem só do número da porta
            dados = {"estado": estado, "servico": versao or serv, "nome_servico": serv + palpite}
            blocos.append(bloco("porta", f"{porta}/{proto}  {estado}", texto, **dados))
            continue
        achou = False
        for msg in BASE["mensagens"]:
            if re.search(msg["padrao"], linha):
                achou = True
                if msg["titulo"] not in vistas:
                    vistas.add(msg["titulo"])
                    t = msg["significa"]
                    t += f"\nAtenção: {msg['atencao']}" if msg.get("atencao") else ""
                    t += f"\nPróximo passo: {msg['passo']}" if msg.get("passo") else ""
                    blocos.append(bloco("mensagem", msg["titulo"], t))
                break
        if achou or any(re.search(p, linha) for p in BASE["ignorar"]):
            continue
        desconhecidas.append(linha)
    fechar_scripts()
    if aviso := servicos.muitas_fechadas_na_hora(tudo):
        blocos.append(aviso)
    return blocos, desconhecidas, achar_versoes(tudo)
