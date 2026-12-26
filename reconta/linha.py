"""O Reconta no terminal, sem janela. Explica um texto, um scan salvo ou o que chegar por |.

Nunca roda o comando que recebe e não usa a internet.
"""

import os
import re
import shutil
import sys
import textwrap
from pathlib import Path

import dois_scans
import motor
import progresso
import reteste
import scan_salvo
import segredos
from rede import VERSAO

AJUDA = f"""Reconta {VERSAO}: explica comandos e resultados de reconhecimento. Não roda o comando.

Como usar:
  reconta "nmap -sV 192.168.56.101"     explica um comando
  reconta scan.xml                      explica um scan salvo (.nmap, .xml ou .gnmap)
  nmap 192.168.56.101 | reconta         explica o resultado que chegar
  reconta "o que é filtered"            responde uma dúvida

Opções, sempre antes do texto:
  --tudo       mostra também a explicação de cada porta e como se defender
  --conferir   mostra o que rodar para conferir um relatório salvo: reconta --conferir relatorio.html
  --comparar   mostra o que mudou entre dois scans salvos: reconta --comparar antes.xml depois.xml
  --janela     abre o Reconta na área de trabalho
  --sem-cor    não usa cores
  --versao     mostra a versão
  --ajuda      mostra esta ajuda"""
CORES = {"erro": 31, "aviso": 33, "ok": 32, "titulo": 1, "suave": 2, "comando": 36}
NIVEIS = {
    "passivo": ("ok", "Passivo"),
    "leve": ("aviso", "Contato leve"),
    "ativo": ("erro", "Ativo: só em alvo seu ou com autorização por escrito"),
}
CONTROLE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069]")
MAX_PORTAS = 40
MAX_MUDANCAS = 40
CLASSES = {"aviso": "aviso", "ok": "ok", None: "titulo"}  # cor das explicações da comparação


class Tela:
    """Junta as linhas da resposta, com cor e quebra na largura do terminal."""

    def __init__(self, cor, largura):
        self.cor, self.largura, self.linhas = cor, largura, []

    def pintar(self, texto, estilo):
        """Texto com cor. Tira códigos escondidos, que um servidor poderia usar para enganar o terminal."""
        texto = CONTROLE.sub("", texto)
        return f"\x1b[{CORES[estilo]}m{texto}\x1b[0m" if self.cor and estilo else texto

    def por(self, texto, estilo=None, recuo=0):
        """Acrescenta um texto, com uma quebra a cada linha dele."""
        for linha in texto.split("\n"):
            pedacos = textwrap.wrap(
                CONTROLE.sub("", linha),
                self.largura - recuo,
                break_long_words=False,
                break_on_hyphens=False,
                drop_whitespace=True,
                replace_whitespace=False,
            )
            self.linhas += [" " * recuo + self.pintar(p, estilo) for p in pedacos or [""]]

    def comando(self, texto):
        """Um comando nunca é quebrado, para poder ser copiado inteiro."""
        self.linhas.append("    " + self.pintar(texto, "comando"))

    def secao(self, titulo, estilo="titulo"):
        """Título de uma parte, com uma linha vazia antes."""
        self.linhas.append("")
        self.por(titulo, estilo)

    def blocos(self, blocos, estilo="titulo"):
        """Título e texto de cada bloco."""
        for b in blocos:
            self.por(b["titulo"], estilo, 2)
            if b["texto"]:
                self.por(b["texto"], None, 4)
            if b.get("comando"):
                self.comando(b["comando"])


def montar(r, tela, tudo=False):
    """Escreve na tela a resposta de motor.explicar."""

    def de(*tipos):
        return [b for b in r["blocos"] if b["tipo"] in tipos]

    if r["nivel"]:
        tela.por("● " + NIVEIS[r["nivel"]][1], NIVEIS[r["nivel"]][0])
    alertas = de("alerta")
    frase = r["resumo"] or next((b["titulo"] for b in de("ok")), "")
    if frase:
        n = sum(not b.get("aba") for b in alertas)  # proteção ausente não conta como alerta
        extra = f", {n} alerta{'s' if n > 1 else ''}" if n else ""
        tela.por(frase.rstrip(".") + extra, "titulo")
    for tipo in ("erro", "aviso"):
        if de(tipo):
            tela.secao("PROBLEMAS" if tipo == "erro" else "AVISOS")
            tela.blocos(de(tipo), tipo)
    for titulo, dados in (("COMANDO CORRIGIDO", r["corrigido"]), ("VERSÃO MAIS LEVE", r["leve"])):
        if dados:
            tela.secao(titulo, "ok")
            tela.por(dados["mudancas"], None, 2)
            tela.comando(dados["comando"])
    if alertas:
        tela.secao("MERECE ATENÇÃO")
        tela.blocos(alertas, "aviso")
    portas = [b for b in de("porta") if "/" in b["titulo"]]
    if portas:
        tela.secao("PORTAS")
        _portas(r["blocos"], tela, tudo)
    outros = de("mensagem", "script", "dica", "vazio", "sugestao", "info")
    outros += [b for b in de("porta") if "/" not in b["titulo"]]
    if de("parte"):
        tela.secao("CADA PARTE")
        tela.blocos(de("parte"), "comando")
    if outros:
        tela.secao("EXPLICAÇÃO")
        tela.blocos(outros)
    if r["proximos"]:
        tela.secao("PRÓXIMOS PASSOS")
        for titulo, comando, _ in r["proximos"]:
            tela.por(titulo, None, 2)
            tela.comando(comando)
    if r["trilha"]:
        etapa = r["trilha"]["etapas"][r["trilha"]["atual"]]
        tela.secao(
            f"Etapa {r['trilha']['atual'] + 1} de {len(r['trilha']['etapas'])}: {etapa['nome']}", "suave"
        )
    if tudo and r["defesa"]:
        tela.secao("COMO SE DEFENDER")
        tela.por(r["defesa"]["texto"], None, 2)
    if portas and not tudo:
        tela.por("Para ver a explicação de cada porta, use --tudo.", "suave")


def _portas(blocos, tela, tudo):
    """Tabela das portas de cada máquina ou, com --tudo, a explicação de cada uma."""
    mostradas = total = 0
    varias = sum(b["tipo"] == "secao" and b["titulo"].startswith("Resultado de") for b in blocos) > 1
    for b in blocos:
        if varias and b["tipo"] == "secao":
            tela.por(b["titulo"], "titulo", 2)
        elif b["tipo"] == "porta" and "/" in b["titulo"]:
            total += 1
            if tudo:
                tela.blocos([b], "comando")
            elif mostradas < MAX_PORTAS:
                mostradas += 1
                porta = b["titulo"].split()[0]
                tela.por(f"{porta:<10} {b['estado']:<14} {b.get('servico') or ''}".rstrip(), None, 2)
    if not tudo and total > mostradas:
        tela.por(f"… e mais {total - mostradas}. Use --tudo para ver todas.", "suave", 2)


def explicar(texto, tudo=False, cor=False, largura=80):
    """Explicação completa de um texto, pronta para imprimir."""
    texto, escondidos = motor.preparar(texto)
    tela = Tela(cor, largura)
    if escondidos:
        tela.por(f"Escondi {' e '.join(escondidos)}. Cuidado ao selecionar ou colar.", "aviso")
    r = motor.explicar(texto)
    progresso.avisar_cobertura(r)
    montar(r, tela, tudo)
    return "\n".join(tela.linhas).strip("\n")


def _abrir_dois(argumentos):
    """Os dois scans de --comparar. A mensagem de erro diz qual dos arquivos falhou."""
    if len(argumentos) != 2:
        raise scan_salvo.FalhaArquivo("Escolha dois arquivos: reconta --comparar antes.xml depois.xml")
    scans = []
    for caminho in argumentos:
        try:
            scans.append(dois_scans.abrir(caminho))
        except scan_salvo.FalhaArquivo as e:
            raise scan_salvo.FalhaArquivo(f"{segredos.limpar(Path(caminho).name)}: {e}") from e
    return scans


def mostrar_comparacao(comparacao, tudo=False, cor=False, largura=80):
    """O que mudou entre dois scans, pronto para imprimir."""
    tela = Tela(cor, largura)
    tela.por(dois_scans.titulo(comparacao), "titulo")
    for nome, scan in (("Antes: ", comparacao.antes), ("Depois:", comparacao.depois)):
        tela.por(f"{nome} {scan.arquivo}, {dois_scans.quando(scan)}", "suave")
    if comparacao.avisos:
        tela.secao("COMPARE COM CUIDADO", "aviso")
        for aviso in comparacao.avisos:
            tela.por(aviso, None, 2)
        if comparacao.refazer:
            tela.por("Para comparar direito, rode igual ao primeiro:", None, 2)
            tela.comando(comparacao.refazer)
    certas = [m for m in comparacao.mudancas if m.tipo != dois_scans.INCERTA]
    incertas = [m for m in comparacao.mudancas if m.tipo == dois_scans.INCERTA]
    for titulo, lista in (("O QUE MUDOU", certas), ("NÃO DEU PARA CONFIRMAR", incertas)):
        if lista:
            tela.secao(titulo)
            _mudancas(lista, tela, tudo)
    if certas and not tudo:
        tela.por("Para ver o que cada mudança pode significar, use --tudo.", "suave")
    return "\n".join(tela.linhas)


def _mudancas(lista, tela, tudo):
    """As mudanças de cada máquina. Com --tudo, mostra também o que elas podem significar."""
    mostradas = lista if tudo else lista[:MAX_MUDANCAS]
    grupos = {}
    for m in mostradas:
        grupos.setdefault(m.maquina, []).append(m)
    for maquina, mudancas in grupos.items():
        tela.por(maquina, "titulo", 2)
        for m in mudancas:
            tela.por(f"{dois_scans.nome_do_tipo(m)}: {m.texto}", None, 4)
            if valores := dois_scans.valores(m):
                tela.por(valores, "suave", 6)
        if tudo:
            for titulo, texto, classe in dois_scans.explicar(mudancas):
                tela.por(titulo, CLASSES[classe], 4)
                tela.por(texto, None, 6)
            if passo := dois_scans.proximo(mudancas):
                tela.por(passo[0], None, 4)
                tela.comando(passo[1])
    if len(lista) > len(mostradas):
        tela.por(f"… e mais {len(lista) - len(mostradas)}. Use --tudo para ver todas.", "suave", 2)


def _relatorio(anterior):
    """O que rodar para conferir um relatório salvo."""
    linhas = [f"{anterior.nome}, relatório de {anterior.data}. Para conferir de novo, rode:"]
    for comando, pontos in reteste.por_comando(reteste.comecar(anterior)).items():
        if comando and not pontos[0].da_para_copiar:
            linhas += ["", "  Comando fora do comum. Só rode se entender cada parte:"]
        else:
            linhas.append("")
        linhas.append(f"  {comando or 'o mesmo comando de antes, que não foi guardado'}")
        linhas += [f"    - {p.nome} ({p.maquina})" for p in pontos]
    return "\n".join(
        [
            *linhas,
            "",
            "Leia cada comando antes de rodar: ele veio do arquivo.",
            "Para comparar o resultado, use Conferir de novo na janela do Reconta.",
        ]
    )


def _texto_recebido(partes):
    """O que a pessoa quer entender: um arquivo, um texto ou o que veio por |."""
    if not partes:
        return sys.stdin.read()
    if len(partes) == 1:
        arquivo = Path(partes[0])
        if arquivo.suffix in (".xml", ".nmap", ".gnmap") or arquivo.is_file():
            return scan_salvo.abrir(arquivo)
        return partes[0]
    import shlex

    return shlex.join(partes)  # reconta nmap -sV 10.0.0.1, sem aspas


def main(argumentos):
    """Lê as opções, que vêm antes do texto, e imprime a explicação. Devolve o código de saída."""
    opcoes = set()
    while argumentos and argumentos[0] in (
        "--tudo", "--janela", "--conferir", "--comparar",
        "--sem-cor", "--versao", "--ajuda", "-h", "--help", "--version"
    ):  # fmt: skip
        opcoes.add(argumentos.pop(0))
    if "--versao" in opcoes or "--version" in opcoes:
        print(f"Reconta {VERSAO}")
        return 0
    if "--janela" in opcoes:
        janela = Path(__file__).with_name("reconta.py")
        os.execv(sys.executable, [sys.executable, str(janela)])
    if opcoes & {"--ajuda", "-h", "--help"} or (
        not argumentos and "--comparar" not in opcoes and sys.stdin.isatty()
    ):
        print(AJUDA)
        return 0
    try:
        if "--conferir" in opcoes:
            print(_relatorio(reteste.ler(argumentos[0] if argumentos else "")))
            return 0
        if "--comparar" in opcoes:
            comparacao = dois_scans.comparar(*_abrir_dois(argumentos))
            print(mostrar_comparacao(comparacao, "--tudo" in opcoes, *_tela(opcoes)))
            return 0
        texto = _texto_recebido(argumentos)
    except scan_salvo.FalhaArquivo as e:
        print(e, file=sys.stderr)
        return 1
    if not texto.strip():
        print("Não recebi nenhum texto. Veja: reconta --ajuda", file=sys.stderr)
        return 1
    print(explicar(texto, "--tudo" in opcoes, *_tela(opcoes)))
    return 0


def _tela(opcoes):
    """(usar cores, largura) do terminal da pessoa."""
    cor = sys.stdout.isatty() and "--sem-cor" not in opcoes and not os.environ.get("NO_COLOR")
    return cor, max(40, min(shutil.get_terminal_size().columns, 100))


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:  # reconta ... | head
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
