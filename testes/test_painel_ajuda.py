"""Tela de Pedir ajuda (0.24), com a interface de verdade."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import base  # prepara o caminho do código, por isso vem antes

# isort: split
import config

try:
    import gi

    for biblioteca, versao in (("Gdk", "3.0"), ("Gtk", "3.0")):
        gi.require_version(biblioteca, versao)
    from gi.repository import Gdk, Gtk

    import anonimo
    from balao import Balao
    from painel_ajuda import AVISO

    TEM_TELA = Gdk.Display.get_default() is not None
except (ImportError, ValueError):  # Python sem GTK
    TEM_TELA = False


@unittest.skipUnless(TEM_TELA, "sem interface gráfica")
class Tela(unittest.TestCase):
    """Usa preferências em uma pasta temporária e não consulta a internet."""

    def setUp(self):
        pasta = tempfile.TemporaryDirectory()
        self.addCleanup(pasta.cleanup)
        cfg = Path(pasta.name) / "config.json"
        cfg.write_text('{"curiosidades": false}')
        troca = mock.patch.object(config, "CFG", cfg)
        troca.start()
        self.addCleanup(troca.stop)
        self.balao = Balao(mock.Mock(**{"altura_livre.return_value": 800}))
        self.addCleanup(self.balao.destroy)
        self.r = base.explicar(base.META, base.LAB)
        self.balao.mostrar(base.META, self.r, [])
        self.esperar()

    def esperar(self):
        while Gtk.events_pending():
            Gtk.main_iteration()

    def pecas(self, tipo, onde=None):
        """Peças visíveis de um tipo, em qualquer profundidade."""
        onde = onde or self.balao.saida
        if not onde.get_visible():
            return []
        filhas = onde.get_children() if isinstance(onde, Gtk.Container) else []
        return [onde] * isinstance(onde, tipo) + [x for f in filhas for x in self.pecas(tipo, f)]

    def textos(self):
        return [x.get_text() for x in self.pecas(Gtk.Label)]

    def clicar(self, nome):
        next(b for b in self.pecas(Gtk.Button) if nome in (b.get_label() or "")).clicked()
        self.esperar()

    def test_mostra_o_texto_inteiro_e_o_aviso(self):
        self.clicar("Pedir ajuda")
        textos = self.textos()
        self.assertIn(AVISO, textos)
        partes = anonimo.para_ajuda(self.r).split("\n\n")
        self.assertEqual([t for t in textos if t in partes], partes)
        self.assertNotIn("192.168.56.101", "\n".join(textos))

    def test_copiar(self):
        self.clicar("Pedir ajuda")
        with mock.patch("balao.Gtk.Clipboard.get") as area:
            self.clicar("Copiar")
        area.return_value.set_text.assert_called_once_with(anonimo.para_ajuda(self.r), -1)
        self.assertIn("Copiado", self.textos())

    def test_voltar_mostra_a_mesma_resposta(self):
        antes, filhas = self.textos(), self.balao.saida.get_children()
        self.balao.trocavel = True
        for _ in range(2):
            self.clicar("Pedir ajuda")
            self.assertFalse(self.balao.trocavel)
            self.clicar("Voltar")
            self.assertEqual((self.textos(), self.balao.saida.get_children()), (antes, filhas))
            self.assertTrue(self.balao.trocavel)

    def test_nova_resposta_tira_a_tela(self):
        self.clicar("Pedir ajuda")
        self.balao.mostrar(base.META, self.r, [])
        self.esperar()
        self.assertNotIn(AVISO, self.textos())
        self.assertIn("Pedir ajuda", self.textos())

    def test_comando_do_arquivo_nao_aparece_na_caixa_nem_na_ia(self):
        def na_caixa():
            b = self.balao.campo.get_buffer()
            return b.get_text(*b.get_bounds(), False)

        texto = f"# Nmap as: nmap -sV 192.168.56.101\n{base.META}"
        self.balao.escrever(texto)
        self.assertEqual(na_caixa(), base.META)
        with mock.patch.object(self.balao, "_em_segundo_plano") as analisar:
            self.balao.analisar()
            self.assertEqual(analisar.call_args[0][0], texto)  # Explicar de novo não perde o comando
            self.balao.campo.get_buffer().set_text("outro texto")
            self.balao.analisar()
            self.assertEqual(analisar.call_args[0][0], "outro texto")
        self.balao.mostrar(texto, {**self.r, "lacuna": True}, [])
        with (
            mock.patch.object(self.balao, "preparar_ia") as perguntar,
            mock.patch("balao.ia.nao_ajudou") as anotar,
        ):
            self.clicar("Perguntar à IA")
            self.clicar("Isso não ajudou")
        self.assertEqual(perguntar.call_args[0][0], base.META)
        self.assertEqual(anotar.call_args[0][0], base.META)

    def test_sem_o_que_contar(self):
        with mock.patch.object(anonimo, "para_ajuda", return_value=""):
            self.clicar("Pedir ajuda")
        self.assertIn("Não achei portas para contar neste resultado.", self.textos())
        self.clicar("Voltar")
        self.assertIn("Pedir ajuda", self.textos())


if __name__ == "__main__":
    unittest.main()
