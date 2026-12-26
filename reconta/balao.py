"""O balão de resposta do Reconta: pequeno por padrão, cresce só quando a pessoa pede."""

import re
import threading

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk, Pango  # noqa: E402

import atalho  # noqa: E402
import atualizacao  # noqa: E402
import comparar  # noqa: E402
import curiosidades  # noqa: E402
import enderecos  # noqa: E402
import ia  # noqa: E402
import mapa_rede  # noqa: E402
import pagina  # noqa: E402
import progresso  # noqa: E402
import relatorio  # noqa: E402
import reteste  # noqa: E402
import scan_salvo  # noqa: E402
from comum import FERRAMENTAS  # noqa: E402
from config import ler_cfg  # noqa: E402
from estilo import bola, botao, classes, pilha, rotulo  # noqa: E402
from motor import MAX_LETRAS, explicar, preparar  # noqa: E402
from painel_achados import PainelAchados  # noqa: E402
from painel_ajuda import PainelAjuda  # noqa: E402
from painel_alvo import PainelAlvo  # noqa: E402
from painel_comparar import PainelComparar  # noqa: E402
from painel_config import PainelConfig  # noqa: E402
from painel_dominio import PainelDominio  # noqa: E402
from painel_falhas import PainelFalhas  # noqa: E402
from painel_ia import PainelIA  # noqa: E402
from painel_investigacao import PainelInvestigacao  # noqa: E402
from painel_ip import PainelIp  # noqa: E402
from painel_mapa import PainelMapa  # noqa: E402
from painel_montador import PainelMontador  # noqa: E402
from painel_portas import PainelPortas  # noqa: E402
from painel_secoes import PainelSecoes, Secao  # noqa: E402
from painel_trilha import PainelTrilha  # noqa: E402

NOMES = {None: "Pronto para ajudar", "passivo": "Passivo", "leve": "Contato leve", "ativo": "Ativo"}
AVISOS = {"ativo": "Só em alvo seu ou com autorização por escrito."}
LARG, MARGEM = 348, 15


class Balao(
    PainelConfig,
    PainelIA,
    PainelFalhas,
    PainelTrilha,
    PainelIp,
    PainelDominio,
    PainelInvestigacao,
    PainelMontador,
    PainelComparar,
    PainelPortas,
    PainelMapa,
    PainelAchados,
    PainelAjuda,
    PainelAlvo,
    PainelSecoes,
    Gtk.Window,
):
    """Janela de resposta, presa ao ícone flutuante."""

    def __init__(self, icone):
        super().__init__(title="Reconta", decorated=False, skip_taskbar_hint=True, resizable=False)
        self.icone, self.vez = icone, 0
        self.escrito = ""  # o que escrever recebeu por último
        self.trocavel = False  # diz se uma nova seleção pode substituir esta tela
        self.versao_nova = None
        self.memoria, self.extras = comparar.Memoria(), []
        self.scans = [None, None]  # os dois escolhidos em Comparar dois scans
        self.set_type_hint(Gdk.WindowTypeHint.DIALOG)
        self.set_keep_above(True)
        self.set_app_paintable(True)
        visual = self.get_screen().get_rgba_visual()
        if visual:
            self.set_visual(visual)
        classes(self, "pop")
        self.connect("delete-event", lambda *_: self.hide() or True)
        self.connect("key-press-event", self.tecla)
        self.connect("size-allocate", lambda *_: self.icone.encostar_balao())

        fora = classes(pilha(10), "balao")
        self.add(fora)
        self.topo = Gtk.Box(spacing=8, margin_start=MARGEM, margin_end=MARGEM - 4, margin_top=10)
        fora.pack_start(self.topo, False, False, 0)
        self.sinal = Gtk.Box(spacing=8)
        self.topo.pack_start(self.sinal, True, True, 0)
        for sinal, nome, acao in (("✕", "Fechar", self.hide), ("⚙", "Configurações", self.configuracoes)):
            b = botao(sinal, lambda _, acao=acao: acao(), "link", "icone")
            b.set_tooltip_text(nome)
            b.get_accessible().set_name(nome)
            self.topo.pack_end(b, False, False, 0)
        self.topo.pack_end(
            botao("Escrever", lambda *_: self.mostrar_campo(not self.escrita.get_visible()), "link"),
            False,
            False,
            0,
        )

        self.investigacao = None
        self.faixa = classes(Gtk.Box(spacing=8, no_show_all=True), "faixa")
        self.faixa.set_margin_start(MARGEM)
        self.faixa.set_margin_end(MARGEM)
        fora.pack_start(self.faixa, False, False, 0)
        self.alvo = None  # máquina fixada. Só na memória
        self.faixa_alvo = classes(Gtk.Box(spacing=8, no_show_all=True), "faixa", "alvo")
        self.faixa_alvo.set_margin_start(MARGEM)
        self.faixa_alvo.set_margin_end(MARGEM)
        fora.pack_start(self.faixa_alvo, False, False, 0)
        self.nome_ficha = rotulo("", "resumo")  # domínio investigado, acima das abas
        self.nome_ficha.set_no_show_all(True)
        self.nome_ficha.set_margin_start(MARGEM)
        self.nome_ficha.set_margin_end(MARGEM)
        fora.pack_start(self.nome_ficha, False, False, 0)
        self.barra = classes(Gtk.Box(no_show_all=True), "abas")
        fora.pack_start(self.barra, False, False, 0)
        self.rolagem = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER, margin_bottom=12)
        self.corpo = pilha(10, margin_start=MARGEM, margin_end=MARGEM)
        self.rolagem.add(self.corpo)
        fora.pack_start(self.rolagem, True, True, 0)

        self.escrita = pilha(8)
        self.campo = Gtk.TextView(
            wrap_mode=Gtk.WrapMode.CHAR,
            left_margin=8,
            right_margin=8,
            top_margin=6,
            bottom_margin=6,
            accepts_tab=False,
        )
        rol = classes(Gtk.ScrolledWindow(), "campo")
        rol.set_size_request(-1, 76)
        rol.add(self.campo)
        self.escrita.pack_start(rol, False, False, 0)
        linha = Gtk.Box(spacing=8)
        linha.pack_start(botao("Explicar", lambda *_: self.analisar(), "forte"), False, False, 0)
        linha.pack_start(botao("Colar copiado", lambda *_: self.colar()), False, False, 0)
        self.escrita.pack_start(linha, False, False, 0)
        self.corpo.pack_start(self.escrita, False, False, 0)
        self.saida = pilha(10)
        self.corpo.pack_start(self.saida, False, False, 0)
        self.detalhe = pilha(0, no_show_all=True)
        self.corpo.pack_start(self.detalhe, False, False, 0)
        fora.show_all()
        self.boas_vindas()

    def mudou(self):
        """Recalcula a altura: a do conteúdo, até o espaço livre na tela."""

        def f():
            _, alt = self.corpo.get_preferred_height_for_width(LARG - 2)
            barra = sum(
                w.get_preferred_height_for_width(LARG - 2)[1] + 10
                for w in (self.faixa, self.faixa_alvo, self.nome_ficha, self.barra)
                if w.get_visible()
            )
            alvo = max(40, min(alt, self.icone.altura_livre() - 74 - barra))
            if self.rolagem.get_size_request() != (LARG - 2, alvo):
                self.rolagem.set_size_request(LARG - 2, alvo)
            return False

        GLib.idle_add(f)

    def tecla(self, _, e):
        """Esc fecha. Ctrl+Enter explica."""
        if e.keyval == Gdk.KEY_Escape:
            self.hide()
            return True
        if (
            e.keyval in (Gdk.KEY_Return, Gdk.KEY_KP_Enter)
            and e.state & Gdk.ModifierType.CONTROL_MASK
            and self.escrita.get_visible()
        ):
            self.analisar()
            return True
        return False

    def mostrar_campo(self, sim):
        """Mostra ou esconde a caixa de texto."""
        self.escrita.set_visible(sim)
        if sim:
            self.rolagem.get_vadjustment().set_value(0)
            self.campo.grab_focus()
        self.mudou()

    def escrever(self, texto):
        """Põe um texto na caixa, sem analisar. O comando que veio do arquivo não aparece nela."""
        self.escrito = texto
        self.campo.get_buffer().set_text(scan_salvo.sem_comando(texto))

    def colar(self):
        """Explica o que a pessoa copiou."""

        def chegou(_, texto):
            if texto and texto.strip():
                self.explicar_texto(texto)
            else:
                self.limpar()
                self.caixa(
                    "Não há texto copiado", "Copie no terminal com Ctrl+Shift+C e tente de novo.", "aviso"
                )

        Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).request_text(chegou)

    def explicar_texto(self, texto):
        """Vindo da seleção ou da cópia: a caixa de texto fica escondida."""
        self.escrever(texto.strip()[: MAX_LETRAS + 1])  # um a mais, para o motor saber que cortou
        self.analisar()
        self.mostrar_campo(False)

    def limpar(self, nivel=None):
        """Apaga a resposta atual e mostra o nível de contato no topo."""
        self.vez += 1  # respostas atrasadas passam a ser ignoradas
        self.trocavel = False
        for f in self.saida.get_children():
            self.saida.remove(f)
        self.limpar_secoes()
        self.nome_ficha.hide()
        self.mostrar_faixa()
        self.mostrar_alvo()
        for f in self.sinal.get_children():
            self.sinal.remove(f)
        self.sinal.pack_start(bola(nivel), False, False, 0)
        self.sinal.pack_start(rotulo(NOMES[nivel], "nivel"), True, True, 0)
        self.sinal.show_all()
        self.icone.mudar(nivel)

    def por(self, w, onde=None):
        """Acrescenta uma peça à resposta e ajusta a altura."""
        (onde or self.saida).pack_start(w, False, False, 0)
        w.show_all()
        self.mudou()
        return w

    def caixa(self, titulo, texto="", classe=None, onde=None, mono=False):
        """Caixa colorida com título e texto. Devolve a caixa, para receber mais peças."""
        c = classes(pilha(3), "caixa", *([classe] if classe else []))
        c.pack_start(rotulo(titulo, "nome", *(["mono"] if mono else [])), False, False, 0)
        if texto:
            c.pack_start(rotulo(texto), False, False, 0)
        return self.por(c, onde)

    @staticmethod
    def copiar(b, texto):
        """Copia o texto e confirma no próprio botão."""
        Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(texto, -1)
        b.set_label("Copiado")

    def comando(self, c, texto):
        """Acrescenta um comando com o botão Copiar."""
        linha = Gtk.Box(spacing=8)
        linha.pack_start(rotulo(texto, "mono"), True, True, 0)
        linha.pack_end(botao("Copiar", lambda b: self.copiar(b, texto), "forte"), False, False, 0)
        self.por(linha, c)

    def abre(self, titulo, preencher, detalhe="", onde=None, aberto=False, colunas=None):
        """Linha que abre ao clicar. O conteúdo só é criado na primeira vez.

        Devolve o botão da linha. Em botão.detalhe fica o texto da direita, que pode ser trocado.
        """
        grupo, dentro = pilha(0), pilha(8, margin_bottom=6)
        dentro.set_no_show_all(True)
        b = classes(Gtk.Button(), "abre")
        conteudo = Gtk.Box(spacing=8)
        if colunas:
            for texto, larg in colunas:
                r = rotulo(texto, *(["mono", "nome"] if larg == 48 else []))
                if larg:
                    r.set_size_request(larg, -1)
                    r.set_hexpand(False)
                conteudo.pack_start(r, not larg, not larg, 0)
        else:
            conteudo.pack_start(rotulo(titulo, "nome"), True, True, 0)
            b.detalhe = classes(
                Gtk.Label(label=detalhe, ellipsize=Pango.EllipsizeMode.END, max_width_chars=20), "suave"
            )
            conteudo.pack_start(b.detalhe, False, False, 0)
        seta = classes(Gtk.Label(label="▸"), "suave")
        conteudo.pack_end(seta, False, False, 0)
        b.add(conteudo)
        b.get_accessible().set_name(titulo)
        feito = []

        def alternar(*_):
            abrir = not dentro.get_visible()
            if abrir and not feito:
                feito.append(1)
                preencher(dentro)
            dentro.set_visible(abrir)
            seta.set_text("▾" if abrir else "▸")
            self.mudou()

        b.connect("clicked", alternar)
        grupo.pack_start(Gtk.Separator(), False, False, 0)
        grupo.pack_start(b, False, False, 0)
        grupo.pack_start(dentro, False, False, 0)
        self.por(grupo, onde)
        if aberto:
            alternar()
        return b

    def boas_vindas(self):
        """Tela inicial, com a caixa de texto aberta."""
        self.limpar()
        dica = (
            f"Selecione um texto no terminal e aperte {atalho.NOME}."
            if atalho.ligado()
            else "Selecione um texto no terminal e clique em mim."
        )
        self.por(rotulo(dica))
        self.por(
            rotulo(
                'Ou escreva acima um comando ou uma dúvida, como "o que é filtered". Eu entendo nmap, dig,'
                f" whois, whatweb e mais {len(FERRAMENTAS) - 4} ferramentas de reconhecimento.",
                "suave",
            )
        )
        self.comandos_do_alvo()
        self.por(botao("Montar um comando", lambda *_: self.montar_comando()))
        nome = "Ver a investigação" if self.investigacao else "Começar investigação"
        self.por(botao(nome, lambda *_: self.comecar_investigacao()))
        self.por(botao("Abrir scan ou página salva", lambda *_: self.abrir_arquivo()))
        self.por(botao("Comparar dois scans", lambda *_: self.comparar_scans()))
        self.por(botao("Ver a trilha do reconhecimento", lambda *_: self.trilha_inteira()))
        self.avisar_versao()
        self.mostrar_campo(True)
        self.trocavel = True

    def analisar(self):
        """Analisa o texto da caixa em segundo plano, para a tela não travar."""
        b = self.campo.get_buffer()
        texto = b.get_text(b.get_start_iter(), b.get_end_iter(), False)
        if not texto.strip():
            return self.boas_vindas()
        if texto == scan_salvo.sem_comando(self.escrito):  # a pessoa não mudou nada
            texto = self.escrito
        self.limpar()
        self.por(rotulo("Analisando…", "suave"))  # a primeira leitura do manual pode levar alguns segundos

        self._em_segundo_plano(texto, self._chegou)

    def _chegou(self, texto, r, escondidos):
        """Mostra a explicação que terminou, ou o defeito que a impediu."""
        if isinstance(r, str):
            self.limpar()
            self.caixa("Algo deu errado aqui", f"Este é um defeito do Reconta. Detalhe: {r}", "erro")
        elif not r["blocos"] and not r["versoes"]:
            self.boas_vindas()
        else:
            self.mostrar(texto, r, escondidos)

    def acompanhar(self, texto, trocou):
        """Troca a resposta pela de uma nova seleção, mas só se o texto for conhecido. Aí chama trocou()."""

        def pronto(texto, r, escondidos):
            if not isinstance(r, str) and r["blocos"] and not any(b["tipo"] == "vazio" for b in r["blocos"]):
                self.escrever(texto)
                self.mostrar(texto, r, escondidos)
                self.mostrar_campo(False)
                trocou()

        self._em_segundo_plano(texto[: MAX_LETRAS + 1], pronto)

    def _em_segundo_plano(self, texto, pronto):
        """Esconde os segredos, explica o texto e chama pronto(texto, resposta, o que foi escondido).

        Se a explicação falhar, a resposta é o texto do erro. Se a tela mudar antes, nada é chamado.
        """
        vez, escondidos = self.vez, []

        def trabalho():
            nonlocal texto, escondidos
            try:
                texto, escondidos = preparar(texto)
                r = explicar(texto)
                progresso.avisar_cobertura(r)
                r["mapa"] = mapa_rede.montar(r)
            except Exception as e:  # nunca deixar o balão preso em "Analisando"
                r = f"{type(e).__name__}: {e}"
            GLib.idle_add(lambda: vez == self.vez and pronto(texto, r, escondidos) and False)

        threading.Thread(target=trabalho, daemon=True).start()

    def abrir_arquivo(self):
        """Pergunta qual scan salvo abrir e o explica."""
        janela = Gtk.FileChooserNative.new(
            "Abrir scan ou página salva", self, Gtk.FileChooserAction.OPEN, "Abrir", "Cancelar"
        )
        janela.set_current_folder(GLib.get_home_dir())
        for nome, padroes in (
            ("Scans e páginas", ("*.nmap", "*.xml", "*.gnmap", "*.txt", "*.html", "*.htm")),
            ("Todos", ("*",)),
        ):
            filtro = Gtk.FileFilter()
            filtro.set_name(nome)
            for padrao in padroes:
                filtro.add_pattern(padrao)
            janela.add_filter(filtro)
        if janela.run() == Gtk.ResponseType.ACCEPT:
            self.explicar_arquivo(janela.get_filename())
        janela.destroy()

    def explicar_arquivo(self, caminho):
        """Explica um scan salvo, ou conta por que ele não pôde ser aberto."""
        if reteste.tem_dados(caminho):
            return self.parece_relatorio(caminho)
        try:
            texto = scan_salvo.abrir(caminho)
        except scan_salvo.FalhaArquivo as e:
            self.limpar()
            self.mostrar_campo(False)
            self.caixa("Não consegui abrir", str(e), "aviso")
            self.por(botao("Escolher outro arquivo", lambda *_: self.abrir_arquivo()))
            return
        if not pagina.parece(texto):
            return self.explicar_texto(texto)
        self.escrever("")  # uma página inteira não cabe na caixa de texto
        self.mostrar_campo(False)
        self.limpar()
        self.por(rotulo("Lendo a página…", "suave"))
        self._em_segundo_plano(texto, self._chegou)

    def mostrar(self, texto, r, escondidos=()):
        """Monta a primeira tela: o principal primeiro, e o resto no placar, que abre em abas."""
        self.limpar(r["nivel"])
        self.trocavel = True
        self.conferir_marcas(r)
        if escondidos and not pagina.parece(texto):
            self.escrever(texto)  # a caixa também fica sem o segredo
            aviso = "Não mostro, não guardo e não envio. Cuidado ao selecionar."
            self.caixa(f"Escondi {' e '.join(escondidos)}", aviso, "aviso")
        tipos = {}
        for b in r["blocos"]:
            tipos.setdefault(b["tipo"], []).append(b)
        self.extras = []  # frases que não estão em r, mas entram no resumo para copiar
        mudanca = self.memoria.registrar(texto, r["alvo"]) if r["portas"] else None
        if mudanca:
            self.extras += [f"Mudança: {frase}" for frase in mudanca["texto"].split("\n")]

        self.avisar_outro_alvo(texto, r)
        resumo = self.manchete(r, tipos)
        if r["nivel"] in AVISOS and not r["resultado"]:
            self.por(rotulo(AVISOS[r["nivel"]], "suave"))
        if r["portas"]:  # em um resultado, os números vêm antes dos avisos
            self.explicacao(r, tipos, mudanca, resumo)
        for tipo in ("erro", "aviso", "dica", "vazio"):
            for b in tipos.get(tipo, []):
                self.caixa(b["titulo"], b["texto"], tipo if tipo in ("erro", "aviso") else None)
        for titulo, dados in (("Comando corrigido", r["corrigido"]), ("Versão mais leve", r["leve"])):
            if dados:
                caixa = self.caixa(self.com_o_alvo(titulo, r), dados["mudancas"], "ok")
                self.comando(caixa, dados["comando"])
        for b in r["blocos"]:  # sugestões de comando: dúvidas e instalação
            if b.get("comando"):
                titulo = self.com_o_alvo(b["titulo"], r) if b.get("inteiro") else b["titulo"]
                self.comando(self.caixa(titulo, b["texto"]), b["comando"])
        if not r["portas"]:
            self.explicacao(r, tipos, mudanca, resumo)
        if r["investigar"]:
            self.oferecer_dominio(r["investigar"])
        if r["proximos"]:
            self.passo(r["proximos"][0])
        outras = r["proximos"][1:]
        if outras:
            self.abre("Outras sugestões", lambda d: [self.passo(p, d) for p in outras], str(len(outras)))
        self.oferecer_alvo(r)
        if ler_cfg().get("curiosidades", True) and (r["versoes"] or r["dominio"]):
            self.mostrar_curiosidades(r["versoes"], r["dominio"])
        if self.investigacao:
            item = self.investigacao.acrescentar(texto, r, self.extras, bool(escondidos))
            self.guardar_no_relatorio(item)
        self.rodape(texto, r)
        self.avisar_versao()

    def explicacao(self, r, tipos, mudanca, resumo):
        """Mostra os textos curtos e o placar com o restante."""
        textos = self.textos_soltos(r, tipos, resumo)
        self.placar(self.montar_secoes(r, tipos, mudanca, textos))

    def manchete(self, r, tipos):
        """Escreve a frase principal, com o número de alertas, e a devolve sem os alertas."""
        principal = tipos.get("ok") or (tipos.get("mensagem") if r["resultado"] else None)
        frase = r["resumo"] or (principal[0]["titulo"] if principal else "")
        if not frase and r["nivel"]:
            frase = "Conferi este comando"
        frase, n = frase.rstrip("."), len([b for b in tipos.get("alerta", []) if not b.get("aba")])
        if frase:
            # com alertas, a lista de portas fica só na aba, para a frase caber em uma linha
            mostrada = re.sub(r" \([^)]*\)", "", frase) if n else frase
            alertas = f", {n} alerta{'s' if n > 1 else ''}" if n else ""
            self.por(rotulo(mostrada + alertas, "resumo"))
        return frase

    def textos_soltos(self, r, tipos, resumo):
        """Mostra explicações curtas já na primeira tela. Devolve as que precisam ir para uma aba."""
        if "parte" in tipos and r["nivel"] is None:  # só uma opção ou palavra: a explicação é a resposta
            self.lista_caixas(tipos.pop("parte"), self.saida, mono=True)
        portas = tipos.get("porta", [])
        textos = (
            tipos.get("mensagem", [])
            + [b for b in tipos.get("info", []) if not b.get("comando")]
            + [b for b in portas if "/" not in b["titulo"]]
        )
        tipos["porta"] = [b for b in portas if "/" in b["titulo"]]
        tipos["pares"] = [b for b in textos if b.get("pares")]
        textos = [b for b in textos if not b.get("pares")]
        if tipos["porta"] or "parte" in tipos or len(textos) > 3:
            return textos
        for b in textos:
            if b["titulo"] == resumo:  # o título não repete a frase principal
                self.por(rotulo(b["texto"]))
            else:
                self.caixa(b["titulo"], b["texto"])
        return []

    def montar_secoes(self, r, tipos, mudanca, textos):
        """Decide quais assuntos viram quadros e abas, e o que entra em cada um."""
        portas, partes, alertas = tipos["porta"], tipos.get("parte", []), tipos.get("alerta", [])
        scripts, secoes = tipos.get("script", []), []
        chaves = [b for b in textos if b.get("chaves")]
        textos = [b for b in textos if b not in chaves]

        def complementos(d):
            """O que acompanha o assunto principal, em linhas que abrem."""
            grupo = self.por(pilha(0), d)
            if scripts:
                n = str(len(scripts))
                self.abre("O que os scripts acharam", lambda x: self.lista_caixas(scripts, x), n, grupo)
            if textos and (portas or partes):
                self.abre("Mais detalhes", lambda x: self.lista_caixas(textos, x), str(len(textos)), grupo)
            if r["desconhecidas"]:
                n = str(len(r["desconhecidas"]))
                self.abre("Linhas que ainda não conheço", lambda x: self.lista_desconhecidas(r, x), n, grupo)
            if r["defesa"]:
                self.abre("Como se defender", lambda x: self.por(rotulo(r["defesa"]["texto"]), x), onde=grupo)

        if portas:
            secoes.append(
                Secao(
                    "Portas",
                    str(len(portas)),
                    lambda d: (self.mostrar_portas(r, d), complementos(d)),
                )
            )
        elif partes:
            secoes.append(
                Secao(
                    "Partes",
                    str(len(partes)),
                    lambda d: (self.lista_caixas(partes, d, mono=True), complementos(d)),
                )
            )
        elif textos or scripts or r["desconhecidas"] or r["defesa"]:
            secoes.append(
                Secao(
                    "Detalhes",
                    str(len(textos)) if textos else "ver",
                    lambda d: (self.lista_caixas(textos, d), complementos(d)),
                )
            )
        por_aba, pares = {}, {b["aba"]: b for b in tipos.get("pares", [])}
        if mapa := r.get("mapa"):  # o mapa já diz o tipo de cada máquina
            pares.pop("Tipos", None)
            n = str(len(mapa.nos))
            secoes.append(Secao("Mapa", n, lambda d: self.mostrar_mapa(mapa, r, d)))
        for b in alertas:
            por_aba.setdefault(b.get("aba", "Atenção"), []).append(b)
        for aba in dict.fromkeys([*por_aba, *pares]):
            lista, b = por_aba.get(aba, []), pares.get(aba)

            def preencher(d, lista=lista, b=b):
                self.lista_alertas(lista, d)
                if b:
                    self.lista_pares(b, d)

            n = b["total"] if b else len(lista)
            secoes.append(Secao(aba, str(n), preencher, "aviso" if lista else ""))
        if chaves:
            secoes.append(Secao("Chaves", chaves[0]["chaves"], lambda d: self.lista_caixas(chaves, d)))
        if mudanca:
            n = mudanca["total"]
            secoes.append(
                Secao("Mudou", str(n), lambda d: self.por(rotulo(mudanca["texto"]), d), "ok" if n else "")
            )
        if r["versoes"]:
            secoes.append(Secao("Falhas", "ver", lambda d: self.lista_versoes(r["versoes"], d)))
        if r["ips"]:
            n = str(min(len(r["ips"]), enderecos.MAXIMO))
            secoes.append(Secao("IP", n, lambda d: self.lista_ips(r, d)))
        if r["trilha"]:
            t = r["trilha"]
            etapa = f"{t['atual'] + 1}/{len(t['etapas'])}"
            secoes.append(Secao("Trilha", etapa, lambda d: self.mostrar_trilha(t, d)))
        return secoes

    def lista_caixas(self, blocos, onde, mono=False):
        """Uma caixa com título e texto para cada bloco."""
        for b in blocos:
            self.caixa(b["titulo"], b["texto"], onde=onde, mono=mono)

    def lista_desconhecidas(self, r, onde):
        """As primeiras linhas que o Reconta não reconheceu."""
        linhas = [linha[:90] for linha in r["desconhecidas"][:8]]
        if len(r["desconhecidas"]) > 8:
            linhas.append("…")
        self.por(rotulo("\n".join(linhas), "mono"), onde)

    def mostrar_curiosidades(self, versoes, dominio):
        """Pesquisa em segundo plano e mostra cada curiosidade assim que ela chega."""
        vez, area = self.vez, self.por(pilha(8))

        def chegou(texto, fonte):
            if vez == self.vez:
                self.extras.append(texto)
                self.por(rotulo(f"Fonte: {fonte}.", "suave"), self.caixa("Curiosidade", texto, "ia", area))
            return False

        def trabalho():
            for curiosidade in curiosidades.pesquisar(versoes, dominio):
                GLib.idle_add(chegou, *curiosidade)

        threading.Thread(target=trabalho, daemon=True).start()

    def passo(self, p, onde=None):
        """Mostra uma sugestão (título, comando, nível)."""
        titulo, cmd, nivel = p
        c = classes(pilha(4), "caixa")
        linha = Gtk.Box(spacing=8)
        linha.pack_start(bola(nivel), False, False, 0)
        linha.pack_start(rotulo(titulo, "nome"), True, True, 0)
        c.pack_start(linha, False, False, 0)
        self.comando(c, cmd)
        self.por(c, onde)

    def lista_alertas(self, alertas, onde):
        """Até 3 alertas já abertos. Se houver mais, uma linha que abre para cada um."""
        if len(alertas) <= 3:
            for b in alertas:
                self.caixa(b["titulo"], b["texto"], "aviso", onde)
            return
        lista = classes(self.por(pilha(0), onde), "caixa", "aviso")
        for b in alertas:
            self.abre(b["titulo"], lambda d, b=b: self.por(rotulo(b["texto"]), d), onde=lista)

    def lista_pares(self, b, onde):
        """Uma linha para cada par (nome, explicação) e a nota no fim."""
        lista = self.por(pilha(0), onde)
        for nome, texto in b["pares"]:
            self._parte(nome, texto, lista)
        self.por(rotulo(b["nota"], "suave"), onde)

    def avisar_versao(self):
        """Linha que abre com as novidades e o comando para atualizar, se houver versão nova."""
        nova = self.versao_nova
        if not nova:
            return

        def detalhes(d):
            texto = "Feche o Reconta (botão direito, Sair), cole no terminal e abra de novo."
            c = self.caixa(nova["novidades"] or "Há uma versão mais nova.", texto, "ok", d)
            self.comando(c, atualizacao.comando())

        self.abre(f"Versão {nova['versao']} disponível", detalhes)

    def rodape(self, texto, r):
        """Botões de IA, de copiar e de "Isso não ajudou", dois em cada linha."""
        texto = scan_salvo.sem_comando(texto)

        def guardar(b):
            try:
                ia.nao_ajudou(texto, r["ferramenta"])
                b.set_label("Anotado neste computador")
            except OSError:
                b.set_label("Não consegui anotar")
            b.set_sensitive(False)

        botoes = []
        if r["lacuna"]:
            botoes.append(
                botao("Perguntar à IA", lambda b: (b.set_sensitive(False), self.preparar_ia(texto, r)))
            )
        if r["resultado"] and r["nivel"]:
            botoes.append(
                botao("Copiar resumo", lambda b: self.copiar(b, relatorio.montar(texto, r, self.extras)))
            )
        if r["portas"]:
            botoes.append(botao("Pedir ajuda", lambda *_: self.pedir_ajuda(r)))
        botoes.append(botao("Isso não ajudou", guardar, "link"))
        for i in range(0, len(botoes), 2):
            linha = Gtk.Box(spacing=10)
            for b in botoes[i : i + 2]:
                linha.pack_start(b, False, False, 0)
            self.por(linha)

    def rolar_fim(self):
        """Desce até o fim da resposta."""

        def f():
            if a := self.rolagem.get_vadjustment():  # vazio se a janela já foi destruída
                a.set_value(a.get_upper())
            return False

        GLib.timeout_add(150, f)
