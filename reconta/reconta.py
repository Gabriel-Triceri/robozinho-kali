#!/usr/bin/python3
"""Ícone flutuante que explica comandos e resultados de ferramentas de reconhecimento.

Só lê o texto selecionado quando você clica ou, se você ligar essa opção, enquanto o balão está aberto.
Não executa o comando selecionado nem vigia a tela.
"""

import math
import os
import subprocess
import sys
import threading

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, Gio, GLib, Gtk  # noqa: E402

import atualizacao  # noqa: E402
import ia  # noqa: E402
from balao import LARG, Balao  # noqa: E402
from config import gravar_cfg, ler_cfg  # noqa: E402
from estilo import CORES, aplicar_tema  # noqa: E402

TAM = 64
PAUSA = 400  # milissegundos sem mexer na seleção, para não ler no meio do arrasto


class Icone(Gtk.Window):
    """Janela pequena com o ícone, que fica por cima das outras e pode ser arrastada."""

    def __init__(self, sair=Gtk.main_quit):
        super().__init__(
            title="Reconta", decorated=False, skip_taskbar_hint=True, skip_pager_hint=True, resizable=False
        )
        self.sair = sair
        self.set_type_hint(Gdk.WindowTypeHint.UTILITY)
        self.set_keep_above(True)
        self.set_accept_focus(False)
        self.stick()
        self.set_app_paintable(True)
        visual = self.get_screen().get_rgba_visual()
        if visual:
            self.set_visual(visual)
        self.nivel, self.inicio = None, None
        self.set_size_request(TAM, TAM)
        self.add_events(
            Gdk.EventMask.BUTTON_PRESS_MASK
            | Gdk.EventMask.BUTTON_RELEASE_MASK
            | Gdk.EventMask.POINTER_MOTION_MASK
        )
        self.connect("draw", self.desenhar)
        self.connect("button-press-event", self.apertou)
        self.connect("motion-notify-event", self.moveu)
        self.connect("button-release-event", self.soltou)
        self.connect("configure-event", self.mudou_lugar)
        self.connect("destroy", lambda *_: self.sair())
        self.gravacao = 0
        self.explicado = ""  # último texto explicado a partir da seleção
        area, cfg = self.area(), ler_cfg()
        x, y = cfg.get("x"), cfg.get("y")
        if not (
            isinstance(x, int)
            and isinstance(y, int)
            and area.x <= x <= area.x + area.width - TAM
            and area.y <= y <= area.y + area.height - TAM
        ):
            x, y = area.x + area.width - TAM - 24, area.y + area.height - TAM - 24
        self.lugar = (x, y)
        self.move(x, y)
        self.popup = Balao(self)
        self.espera = 0
        Gtk.Clipboard.get(Gdk.SELECTION_PRIMARY).connect("owner-change", self.selecao_mudou)
        threading.Thread(target=self.procurar_versao, daemon=True).start()

    def area(self):
        """Área útil da tela, sem os painéis."""
        d = Gdk.Display.get_default()
        return (d.get_primary_monitor() or d.get_monitor(0)).get_workarea()

    def mudar(self, nivel):
        """Troca a cor do ícone para a do nível de contato."""
        self.nivel = nivel
        self.queue_draw()

    def desenhar(self, _, c):
        """Desenha a lupa. A cor da seta mostra o nível de contato."""
        import cairo

        c.set_operator(cairo.OPERATOR_SOURCE)
        transparente = (
            self.get_screen().is_composited() and self.get_visual() == self.get_screen().get_rgba_visual()
        )
        c.set_source_rgba(0.09, 0.13, 0.17, 0 if transparente else 1)
        c.paint()
        c.set_operator(cairo.OPERATOR_OVER)

        def cor(h):
            c.set_source_rgb(*(int(h[i : i + 2], 16) / 255 for i in (1, 3, 5)))

        c.scale(TAM / 84, TAM / 84)  # mesmo desenho de icone.svg, numa grade de 84
        for cx, cy, a in ((59, 25, -90), (59, 59, 0), (25, 59, 90), (25, 25, 180)):
            c.arc(cx, cy, 17, math.radians(a), math.radians(a + 90))
        c.close_path()
        cor("#0f1a24")
        c.fill_preserve()
        cor("#7d93a3")
        c.set_line_width(2)
        c.stroke()
        c.set_line_cap(cairo.LINE_CAP_ROUND)
        c.set_line_join(cairo.LINE_JOIN_ROUND)
        cor("#eef4f8")
        c.set_line_width(5)
        c.arc(38, 38, 17, 0, math.tau)
        c.stroke()
        c.set_line_width(6.5)
        c.move_to(51, 51)
        c.line_to(63, 63)
        c.stroke()
        cor(CORES[self.nivel] if self.nivel else "#6db7ee")
        c.set_line_width(5.6)
        c.move_to(33.5, 30)
        c.line_to(41.5, 38)
        c.line_to(33.5, 46)
        c.stroke()
        return False

    def apertou(self, _, e):
        """Botão direito abre o menu. O esquerdo pode virar clique ou arrasto."""
        if e.type != Gdk.EventType.BUTTON_PRESS:
            return True
        if e.button == 3:
            self.menu(e)
        elif e.button == 1:
            self.inicio = (e.x_root, e.y_root)
        return True

    def moveu(self, _, e):
        """Começa a arrastar quando o mouse anda alguns pixels."""
        if self.inicio and math.dist(self.inicio, (e.x_root, e.y_root)) > 6:
            self.inicio = None
            self.begin_move_drag(1, int(e.x_root), int(e.y_root), e.time)
        return True

    def soltou(self, _, e):
        """Se não arrastou, foi um clique."""
        if e.button == 1 and self.inicio:
            self.inicio = None
            self.clicou()
        return True

    def mudou_lugar(self, _, e):
        """Leva o balão junto e grava a posição quando o ícone para."""
        if (e.x, e.y) != self.lugar:
            self.lugar = (e.x, e.y)
            self.popup.mudou()
            self.encostar_balao()
        if self.gravacao:
            GLib.source_remove(self.gravacao)

        def grava():
            self.gravacao = 0
            x, y = self.get_position()
            gravar_cfg(x=x, y=y)
            return False

        self.gravacao = GLib.timeout_add(700, grava)
        return False

    def clicou(self):
        """Explica a seleção. Se o balão já mostra esse mesmo texto, ou se nada foi selecionado, fecha."""

        def chegou(_, texto):
            if self.popup.get_visible() and (texto or "").strip() in ("", self.explicado):
                self.popup.hide()
            else:
                self.explicar(texto)

        Gtk.Clipboard.get(Gdk.SELECTION_PRIMARY).request_text(chegou)

    def explicar_selecao(self):
        """Usado pelo atalho de teclado: sempre explica, mesmo que o texto seja o mesmo."""
        Gtk.Clipboard.get(Gdk.SELECTION_PRIMARY).request_text(lambda _, texto: self.explicar(texto))

    def explicar(self, texto):
        """Mostra a explicação do texto, ou as boas-vindas se ele estiver vazio."""
        if not self.popup.pode_abrir():
            return
        texto = (texto or "").strip()
        if texto:
            self.explicado = texto
            self.popup.explicar_texto(texto)
        elif not self.popup.get_visible():
            self.popup.boas_vindas()
        self.abrir()

    def selecao_mudou(self, area, _):
        """Com "Acompanhar a seleção" ligado, explica o texto novo, mas só com o balão aberto.

        Fora disso, só fica sabendo que a seleção mudou: não lê o texto.
        """
        if self.espera:
            GLib.source_remove(self.espera)
            self.espera = 0
        minha = area.get_owner() is not None  # texto selecionado dentro do próprio Reconta
        if minha or not self.pode_acompanhar():
            return

        def chegou(_, texto):
            texto = (texto or "").strip()
            if texto and texto != self.explicado and self.pode_acompanhar():
                self.popup.acompanhar(texto, lambda: setattr(self, "explicado", texto))

        def parou():
            self.espera = 0
            area.request_text(chegou)
            return False

        self.espera = GLib.timeout_add(PAUSA, parou)

    def pode_acompanhar(self):
        """A pessoa ligou essa opção, o balão está aberto e a tela atual pode ser trocada?"""
        return self.popup.get_visible() and self.popup.trocavel and bool(ler_cfg().get("acompanhar"))

    def procurar_versao(self):
        """Roda em segundo plano ao abrir. O aviso aparece na próxima resposta."""
        nova = atualizacao.procurar()
        GLib.idle_add(lambda: setattr(self.popup, "versao_nova", nova))

    def em_cima(self):
        """O balão fica acima do ícone, a não ser que haja mais espaço embaixo."""
        a, y = self.area(), self.lugar[1]
        return y - a.y >= a.y + a.height - (y + TAM)

    def altura_livre(self):
        """Altura disponível para o balão."""
        a, y = self.area(), self.lugar[1]
        return max(200, (y - a.y if self.em_cima() else a.y + a.height - (y + TAM)) - 14)

    def encostar_balao(self):
        """Encosta o balão no ícone, sem sair da tela."""
        a, (x, y), alt = self.area(), self.lugar, self.popup.get_allocated_height()
        px = max(a.x + 4, min(x + TAM - LARG, a.x + a.width - LARG - 4))
        self.popup.move(px, max(a.y + 2, y - alt - 6) if self.em_cima() else y + TAM + 6)

    def abrir(self):
        """Mostra o balão, a não ser que ele fosse aparecer por cima de uma apresentação."""
        if not self.popup.pode_abrir():
            return
        self.popup.mudou()
        self.popup.present()
        self.encostar_balao()

    def pedir_saida(self):
        """Fecha o programa. Com um relatório ainda não salvo, pergunta antes."""
        inv = self.popup.investigacao
        if inv and inv.itens and not inv.salvo:
            if self.popup.mapa_reservado():  # a pergunta não apareceria por cima dela
                self.popup.janela_mapa.destroy()
            self.popup.encerrar(self.sair)
            self.abrir()
        else:
            self.sair()

    def menu(self, e):
        """Menu do botão direito."""
        m = Gtk.Menu()
        ajustes = Gtk.MenuItem(label="Configurações")
        ajustes.connect("activate", lambda *_: (self.popup.configuracoes(), self.abrir()))
        montar = Gtk.MenuItem(label="Montar um comando")
        montar.connect("activate", lambda *_: (self.popup.montar_comando(), self.abrir()))
        investigar = Gtk.MenuItem(
            label="Ver a investigação" if self.popup.investigacao else "Começar investigação"
        )
        investigar.connect("activate", lambda *_: (self.popup.comecar_investigacao(), self.abrir()))
        arquivo = Gtk.MenuItem(label="Abrir scan ou página salva…")
        arquivo.connect("activate", lambda *_: (self.abrir(), self.popup.abrir_arquivo()))
        limpar = Gtk.MenuItem(label="Limpar texto e explicação")
        limpar.connect("activate", lambda *_: (self.popup.escrever(""), self.popup.boas_vindas()))
        for i in (ajustes, montar, investigar, arquivo, limpar):  # todos mudam ou mostram o balão
            i.set_sensitive(not self.popup.mapa_reservado())
        lista = Gtk.MenuItem(label="Ver o que não ajudou", sensitive=ia.ARQ_FEEDBACK.exists())
        lista.connect(
            "activate",
            lambda *_: subprocess.Popen(["xdg-open", str(ia.ARQ_FEEDBACK)], stderr=subprocess.DEVNULL),
        )
        esconder = Gtk.MenuItem(label="Esconder por 10 minutos")
        esconder.connect(
            "activate",
            lambda *_: (
                self.popup.hide(),
                self.hide(),
                GLib.timeout_add_seconds(600, lambda: self.show_all() and False),
            ),
        )
        sair = Gtk.MenuItem(label="Sair")
        sair.connect("activate", lambda *_: self.pedir_saida())
        for i in (
            montar,
            investigar,
            arquivo,
            ajustes,
            limpar,
            lista,
            esconder,
            Gtk.SeparatorMenuItem(),
            sair,
        ):
            m.append(i)
        m.show_all()
        m.attach_to_widget(self)
        m.popup_at_pointer(e)
        self.menu_aberto = m


def main():
    """Abre o Reconta, ou avisa o que já está aberto."""
    if os.geteuid() == 0:
        print("Dica: rode como usuário comum. O Reconta não precisa de administrador.", file=sys.stderr)
    aplicar_tema()
    import signal

    signal.signal(signal.SIGINT, signal.SIG_DFL)
    icone = []

    def chamado(app, linha):
        """Roda na primeira abertura e a cada nova chamada, como a do atalho: nunca há dois ícones."""
        if not icone:
            icone.append(Icone(app.quit))
            app.hold()
        icone[0].show_all()
        if "--explicar" in linha.get_arguments():
            icone[0].explicar_selecao()
        return 0

    app = Gtk.Application(application_id="br.reconta.App", flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
    try:
        app.register()
    except GLib.Error:  # sem D-Bus: abre assim mesmo, mas o atalho não funciona
        app = Gtk.Application(
            flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE | Gio.ApplicationFlags.NON_UNIQUE
        )
    app.connect("command-line", chamado)
    app.run(sys.argv)


if __name__ == "__main__":
    main()
