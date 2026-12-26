"""Desenha o relatório em PDF, com o Pango e o Cairo que já vêm com a interface.

As peças são guardadas e desenhadas duas vezes: a primeira descobre em que página cada título cai, e a
segunda escreve o sumário e o total de páginas. Nenhum texto é lido como marcação.
"""

import io

import cairo
import gi

gi.require_version("Pango", "1.0")
gi.require_version("PangoCairo", "1.0")
from gi.repository import Pango, PangoCairo  # noqa: E402

import relatorio_arquivo as arq  # noqa: E402

LARG, ALT = 595.28, 841.89  # A4, em pontos
MARGEM, TOPO, FUNDO = 62, 78, 62
UTIL = LARG - 2 * MARGEM
FOLGA = 6  # espaço dentro das células
SUAVE, LINHA, CLARO, TINTA = "#5b6872", "#c3ccd2", "#eef2f5", "#1d2730"


class Pdf:
    """Tem as mesmas peças de Html e Markdown."""

    tem_figura = True

    def __init__(self, inv):
        self.nome, self.pecas = arq.cortar(inv.nome), []
        self.titulos, self.paginas = [], 0

    def __getattr__(self, peca):
        """Guarda capa, titulo, paragrafo… para desenhar no fim."""
        if peca not in ("capa", "titulo", "paragrafo", "contas", "tabela", "achado", "codigo", "figura"):
            raise AttributeError(peca)
        return lambda *a, **k: self.pecas.append((getattr(self, f"_{peca}"), a, k))

    def fim(self, dados=b""):
        """O arquivo inteiro. dados vira um comentário, que os leitores de PDF ignoram."""
        for _ in range(2):  # na segunda vez, o sumário já sabe as páginas
            saida = io.BytesIO()
            folha = cairo.PDFSurface(saida, LARG, ALT)
            folha.set_metadata(cairo.PDFMetadata.TITLE, f"{arq.TITULO}: {self.nome}")
            self.c = cairo.Context(folha)
            self.anteriores, self.total = self.titulos, self.paginas
            self.titulos, self.paginas, self.y = [], 1, TOPO
            for peca, a, k in self.pecas:
                peca(*a, **k)
            self._rodape()
            folha.finish()
        corpo, final, resto = saida.getvalue().rpartition(b"startxref")
        return corpo + b"%" + dados + b"\n" + final + resto

    # ---- Desenho básico ----

    def _cor(self, cor):
        self.c.set_source_rgb(*(int(cor[i : i + 2], 16) / 255 for i in (1, 3, 5)))

    def _texto(self, t, tamanho=10, largura=UTIL, negrito=False, fonte="Sans"):
        """Texto pronto para medir e escrever."""
        x = PangoCairo.create_layout(self.c)
        x.set_font_description(Pango.FontDescription(f"{fonte}{' Bold' if negrito else ''} {tamanho * 0.75}"))
        x.set_width(int(largura * Pango.SCALE))
        x.set_wrap(Pango.WrapMode.WORD_CHAR)
        x.set_spacing(int(tamanho * 0.25 * Pango.SCALE))
        atributos = Pango.AttrList()
        atributos.insert(Pango.attr_insert_hyphens_new(False))
        x.set_attributes(atributos)
        x.set_text(t, -1)
        return x

    @staticmethod
    def _altura(x):
        return x.get_pixel_size()[1]

    def _escrever(self, x, px, py, cor=TINTA):
        self._cor(cor)
        self.c.move_to(px, py)
        PangoCairo.show_layout(self.c, x)

    def _bloco(self, x, y, larg, alt, fundo=None, borda=None):
        self.c.rectangle(x, y, larg, alt)
        if fundo:
            self._cor(fundo)
            self.c.fill_preserve() if borda else self.c.fill()
        if borda:
            self._cor(borda)
            self.c.set_line_width(0.5)
            self.c.stroke()

    def _rodape(self):
        """Cabeçalho e rodapé, menos na capa."""
        if self.paginas == 1:
            return
        nome = self.nome if len(self.nome) <= 60 else self.nome[:60] + "…"
        for y, esquerda, direita in (
            (34, arq.TITULO, "CONFIDENCIAL"),
            (ALT - 40, nome.replace("\n", " "), f"Página {self.paginas} de {self.total}"),
        ):
            self._escrever(self._texto(esquerda, 8), MARGEM, y, SUAVE)
            x = self._texto(direita, 8)
            self._escrever(x, LARG - MARGEM - x.get_pixel_size()[0], y, SUAVE)
            traco = y + 15 if y < 100 else y - 6
            self._bloco(MARGEM, traco, UTIL, 0.5, LINHA)

    def _nova_pagina(self):
        self._rodape()
        self.c.show_page()
        self.paginas += 1
        self.y = TOPO

    def _caber(self, altura):
        """Passa para a próxima página se não houver espaço."""
        if self.y + altura > ALT - FUNDO and self.y > TOPO:
            self._nova_pagina()

    # ---- Peças ----

    def _capa(self, nome, linhas):
        self._bloco(0, 0, LARG, 330, arq.AZUL)
        self._escrever(
            self._texto(arq.TITULO.replace(" de ", " de\n"), 32, negrito=True), MARGEM, 150, "#ffffff"
        )
        x = self._texto(arq.cortar(nome)[:120], 13)
        self._escrever(x, MARGEM, 250, "#ffffff")
        self.y = 380
        self._campos(linhas)
        x = self._texto(arq.SIGILO, 8.5)
        self._escrever(x, MARGEM, ALT - 70, SUAVE)
        self._nova_pagina()
        self._escrever(self._texto("Sumário", 18, negrito=True), MARGEM, self.y, arq.AZUL)
        self.y += 38
        for titulo, pagina in self.anteriores:
            x = self._texto(titulo, 10.5, UTIL - 40)
            self._escrever(x, MARGEM, self.y)
            n = self._texto(str(pagina), 10.5)
            self._escrever(n, LARG - MARGEM - n.get_pixel_size()[0], self.y)
            self.y += self._altura(x) + 5
            self._bloco(MARGEM, self.y, UTIL, 0.5, LINHA)
            self.y += 7

    def _titulo(self, t, nivel=1, nova_pagina=False):
        if nova_pagina:
            self._nova_pagina()
        t = arq.cortar(t)
        x = self._texto(t, 18 if nivel == 1 else 12.5, negrito=True)
        antes = (18 if nivel == 1 else 10) if self.y > TOPO else 0
        self._caber(antes + self._altura(x) + 70)  # um título nunca fica sozinho no fim da página
        self.y += antes if self.y > TOPO else 0
        if nivel == 1:
            self.titulos.append((t, self.paginas))
        self._escrever(x, MARGEM, self.y, arq.AZUL)
        self.y += self._altura(x) + (10 if nivel == 1 else 6)

    def _paragrafo(self, t, suave=False):
        x = self._texto(arq.cortar(t), 8.5 if suave else 10)
        self._caber(self._altura(x))
        self._escrever(x, MARGEM, self.y, SUAVE if suave else TINTA)
        self.y += self._altura(x) + 9

    def _contas(self, quantos):
        vao, alt = 7, 46
        larg = (UTIL - vao * (len(quantos) - 1)) / len(quantos)
        self._caber(alt)
        for i, (nivel, n) in enumerate(quantos.items()):
            nome, cor, _ = arq.SEVERIDADES[nivel]
            px = MARGEM + i * (larg + vao)
            self._bloco(px, self.y, larg, alt, cor)
            for t, tamanho, y in ((str(n), 19, 5), (nome, 9, 30)):
                x = self._texto(t, tamanho, larg, tamanho > 10)
                x.set_alignment(Pango.Alignment.CENTER)
                self._escrever(x, px, self.y + y, "#ffffff")
        self.y += alt + 12

    def _preparar(self, c, larg, negrito=False):
        """[(texto pronto, cor)] de uma célula."""
        dentro = larg - 2 * FOLGA
        if isinstance(c, arq.Severidade):
            x = self._texto(arq.SEVERIDADES[c.nivel][0], 9, dentro, True)
            x.set_alignment(Pango.Alignment.CENTER)
            return [(x, "#ffffff")]
        if isinstance(c, arq.Evidencia):
            trecho = self._texto(arq.cortar(c.trecho), 8, dentro, fonte="Monospace")
            return [(trecho, TINTA), (self._texto(arq.cortar(c.legenda), 8, dentro), SUAVE)]
        if isinstance(c, arq.Links):
            c = "\n".join(f"{codigo}, {nome}" for codigo, nome, _ in c.lista)
        return [(self._texto(arq.cortar(c), 9, dentro, negrito), TINTA)]

    def _linha(self, celulas, larguras, fundos, negritos=()):
        """Desenha uma linha de tabela. Quem chama já conferiu se ela cabe."""
        prontas = [
            self._preparar(c, w, i in negritos)
            for i, (c, w) in enumerate(zip(celulas, larguras, strict=True))
        ]
        alt = self._altura_linha(prontas)
        px = MARGEM
        for pecas, larg, fundo in zip(prontas, larguras, fundos, strict=True):
            self._bloco(px, self.y, larg, alt, fundo, LINHA)
            y = self.y + FOLGA
            for x, cor in pecas:
                escuro = fundo and fundo not in (CLARO,)
                self._escrever(x, px + FOLGA, y, "#ffffff" if escuro else cor)
                y += self._altura(x) + 4
            px += larg
        self.y += alt

    def _altura_linha(self, prontas):
        return max(sum(self._altura(x) + 4 for x, _ in pecas) - 4 for pecas in prontas) + 2 * FOLGA

    def _medir(self, celulas, larguras):
        return self._altura_linha([self._preparar(c, w) for c, w in zip(celulas, larguras, strict=True)])

    def _tabela(self, cabecalho, linhas, larguras=None):
        partes = larguras or [100 / len(cabecalho)] * len(cabecalho)
        larguras = [UTIL * p / 100 for p in partes]
        n = len(cabecalho)

        def topo():
            self._linha(cabecalho, larguras, [arq.AZUL] * n, range(n))

        self._caber(self._medir(cabecalho, larguras) + (self._medir(linhas[0], larguras) if linhas else 0))
        topo()
        for x in linhas:
            if self.y + self._medir(x, larguras) > ALT - FUNDO:
                self._nova_pagina()
                topo()
            fundos = [arq.SEVERIDADES[c.nivel][1] if isinstance(c, arq.Severidade) else None for c in x]
            self._linha(x, larguras, fundos)
        self.y += 14

    def _campos(self, campos):
        larguras = [UTIL * 0.2, UTIL * 0.8]
        for nome, valor in campos:
            self._caber(self._medir((nome, valor), larguras))
            self._linha((nome, valor), larguras, [CLARO, None], (0,))

    def _achado(self, titulo, nivel, campos):
        nome, cor, _ = arq.SEVERIDADES[nivel]
        larguras = [UTIL * 0.2, UTIL * 0.8]
        x = self._texto(arq.cortar(titulo), 11.5, UTIL - 110, True)
        faixa = self._altura(x) + 14
        self._caber(min(faixa + sum(self._medir(c, larguras) for c in campos), ALT - TOPO - FUNDO))
        self._bloco(MARGEM, self.y, UTIL, faixa, cor)
        self._escrever(x, MARGEM + FOLGA, self.y + 7, "#ffffff")
        n = self._texto(nome, 11.5, 90, True)
        self._escrever(n, LARG - MARGEM - FOLGA - n.get_pixel_size()[0], self.y + 7, "#ffffff")
        self.y += faixa
        self._campos(campos)
        self.y += 18

    def _codigo(self, t):
        for linha in arq.limpo(t).split("\n"):  # linha a linha, para poder passar de página
            x = self._texto(linha[:400] or " ", 8, UTIL - 2 * FOLGA, fonte="Monospace")
            alt = self._altura(x) + 2
            self._caber(alt)
            self._bloco(MARGEM, self.y, UTIL, alt, "#f4f6f8")
            self._escrever(x, MARGEM + FOLGA, self.y + 1)
            self.y += alt
        self.y += 12

    def _figura(self, imagem_png, descricao):
        """Uma imagem na largura útil. Se não couber no resto da página, vai inteira para a próxima."""
        imagem = cairo.ImageSurface.create_from_png(io.BytesIO(imagem_png))
        larg, alt = imagem.get_width(), imagem.get_height()
        escala = min(UTIL / larg, (ALT - TOPO - FUNDO) / alt)
        self._caber(alt * escala)
        self.c.save()
        self.c.translate(MARGEM + (UTIL - larg * escala) / 2, self.y)
        self.c.scale(escala, escala)
        self.c.set_source_surface(imagem, 0, 0)
        self.c.paint()
        self.c.restore()
        self.y += alt * escala + 9
