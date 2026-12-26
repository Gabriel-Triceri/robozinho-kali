"""Parte do balão que mostra e copia o texto para pedir ajuda."""

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402

import anonimo  # noqa: E402
from estilo import botao, classes, pilha, rotulo  # noqa: E402

AVISO = (
    "Endereços e nomes ficaram de fora. Leia antes de mandar: a combinação de portas e versões ainda descreve"
    " o alvo."
)


class PainelAjuda:
    """Métodos de Pedir ajuda usados pela classe Balao."""

    def pedir_ajuda(self, r):
        """Mostra o texto sem endereços nem nomes, para a pessoa conferir antes de copiar.

        A resposta não é apagada: fica escondida atrás desta tela, e Voltar a mostra como estava.
        """
        texto = anonimo.para_ajuda(r)
        escondidas = [w for w in self.saida.get_children() if w.get_visible()]
        rolagem, trocavel = self.rolagem.get_vadjustment().get_value(), self.trocavel
        for w in escondidas:
            w.hide()
        self.trocavel = False  # uma nova seleção não pode tirar o texto da frente de quem está lendo
        tela = self.por(pilha(10))

        def voltar(*_):
            self.saida.remove(tela)
            for w in escondidas:
                w.show()
            self.trocavel = trocavel
            self.mudou()
            self.rolar_para(rolagem)

        self.por(botao("◂ Voltar para a resposta", voltar, "link"), tela).set_halign(Gtk.Align.START)
        self.por(rotulo("Pedir ajuda", "resumo"), tela)
        if not texto:
            self.por(rotulo("Não achei portas para contar neste resultado."), tela)
            return
        self.por(rotulo(AVISO), tela)
        copiar = botao("Copiar", lambda b: self.copiar(b, texto), "forte")
        self.por(copiar, tela).set_halign(Gtk.Align.START)
        caixa = self.por(classes(pilha(12), "caixa"), tela)
        for parte in texto.split("\n\n"):  # um rótulo por máquina: um só, muito alto, não seria desenhado
            self.por(rotulo(parte, "mono"), caixa)
        self.rolagem.get_vadjustment().set_value(0)
        copiar.grab_focus()

    def rolar_para(self, valor):
        """Volta a rolagem para onde estava, depois que a altura é refeita."""

        def f():
            if a := self.rolagem.get_vadjustment():  # vazio se a janela já foi destruída
                a.set_value(valor)
            return False

        GLib.timeout_add(150, f)
