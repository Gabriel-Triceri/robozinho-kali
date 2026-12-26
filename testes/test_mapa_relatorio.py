"""Mapa da rede no relatório (0.24): a figura em cada formato, a segurança do HTML e a volta ao reteste."""

import base64
import re
import struct
import sys
import tempfile
import types
import unittest
import zlib
from unittest import mock

import base  # noqa: F401  (prepara o caminho do código)

# isort: split
import mapa_rede
import relatorio_arquivo as arq
import reteste
from base import META
from test_relatorio_arquivo import SEGUNDA, TEM_PDF, Etiquetas, com

LINHAS = "As linhas dizem só que as máquinas estão na mesma faixa de endereços. Não mostram cabos."


def png(larg=70, alt=45):
    """Uma imagem cinza de teste, feita sem o Cairo."""

    def parte(nome, dados):
        return struct.pack(">I", len(dados)) + nome + dados + struct.pack(">I", zlib.crc32(nome + dados))

    linhas = (b"\0" + b"\xaa\xbb\xcc" * larg) * alt
    topo = struct.pack(">IIBBBBB", larg, alt, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + parte(b"IHDR", topo)
        + parte(b"IDAT", zlib.compress(linhas))
        + parte(b"IEND", b"")
    )


class Mapa(unittest.TestCase):
    """O desenho é trocado por uma imagem de teste."""

    def setUp(self):
        self.desenho = types.SimpleNamespace(png=mock.Mock(return_value=png()))
        troca = mock.patch.dict(sys.modules, desenho_mapa=self.desenho)
        troca.start()
        self.addCleanup(troca.stop)
        self.rede = com(META, SEGUNDA)

    def test_html(self):
        pagina = arq.montar(self.rede, ".html").decode()
        dados = re.search(r'<img src="data:image/png;base64,([A-Za-z0-9+/=]+)" alt="([^"]+)"', pagina)
        self.assertEqual(base64.b64decode(dados[1]), png())
        self.assertIn("2 máquinas", dados[2])
        self.assertIn("default-src 'none'; img-src data:; style-src 'unsafe-inline'", pagina)
        ordem = [pagina.index(x) for x in ("Máquinas encontradas</h2>", "Mapa da rede</h3>", "<img ", LINHAS)]
        self.assertEqual(ordem, sorted(ordem))
        self.assertLess(ordem[-1], pagina.index("Tipo provável"))
        self.assertEqual(pagina.count("Máquinas encontradas"), 1)

    def test_markdown_so_tem_a_tabela(self):
        texto = arq.montar(self.rede, ".md").decode()
        self.assertIn("Tipo provável", texto)
        for fora in ("Mapa da rede", "mostram cabos", "data:image"):
            self.assertNotIn(fora, texto)
        self.desenho.png.assert_not_called()

    def test_uma_maquina_fica_como_era(self):
        for formato in (".html", ".md"):
            antes = arq.montar(com(META), formato)
            self.assertNotIn(b"Mapa da rede", antes)
            self.assertNotIn(b"img-src", antes)
        self.desenho.png.assert_not_called()

    def test_sem_cairo_sai_sem_a_figura(self):
        with mock.patch.dict(sys.modules, desenho_mapa=None):  # o import falha
            pagina = arq.montar(self.rede, ".html").decode()
        self.assertNotIn("<img", pagina)
        self.assertNotIn("mostram cabos", pagina)
        self.assertNotIn("img-src", pagina)
        self.assertIn("Máquinas encontradas", pagina)

    def test_descricao_do_alvo_nao_vira_codigo(self):
        mapa = mapa_rede.da_investigacao(self.rede)
        mapa.redes[0].texto = '"><script>x</script>\u202e'
        with mock.patch.object(mapa_rede, "da_investigacao", return_value=mapa):
            pagina = arq.montar(self.rede, ".html").decode()
        leitor = Etiquetas()
        leitor.feed(pagina)
        self.assertNotIn("script", leitor.nomes)
        self.assertEqual(leitor.nomes.count("img"), 1)
        self.assertNotIn("\u202e", pagina)

    def test_conferir_de_novo_le_todos(self):
        for formato in (".html", ".md", *([".pdf"] if TEM_PDF else [])):
            with tempfile.TemporaryDirectory() as pasta:
                caminho = arq.salvar(com(META, SEGUNDA), f"{pasta}/a", formato)
                self.assertTrue(reteste.tem_dados(caminho))
                self.assertTrue(reteste.ler(caminho).pontos, formato)

    @unittest.skipUnless(TEM_PDF, "sem Pango e Cairo")
    def test_pdf(self):
        for tamanho in ((70, 45), (1400, 1050), (30, 900)):  # a alta demais encolhe até caber
            self.desenho.png.return_value = png(*tamanho)
            conteudo = arq.montar(self.rede, ".pdf")
            self.assertIn(b"/Subtype /Image", conteudo)
            self.assertNotIn(b"/JavaScript", conteudo)

    @unittest.skipUnless(TEM_PDF, "sem Pango e Cairo")
    def test_figura_vai_inteira_para_a_outra_pagina(self):
        from relatorio_pdf import Pdf

        d = Pdf(self.rede)
        d.capa("x", [])
        d.paragrafo("linha\n" * 40)
        d.figura(png(), "x")
        d.fim()
        self.assertEqual(d.paginas, 3)


if __name__ == "__main__":
    unittest.main()
