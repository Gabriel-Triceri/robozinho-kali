"""Aparência do balão: cores, temas claro e escuro e as peças visuais básicas."""

import math

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, Gtk, Pango  # noqa: E402

from config import ler_cfg  # noqa: E402

CORES = {None: "#8fa6b8", "passivo": "#2fa862", "leve": "#e5a50a", "ativo": "#d93a40"}
TEMAS = {
    "claro": dict(
        fundo="#f7fafb",
        tinta="#15202a",
        suave="#53636f",
        caixa="#e3ecf2",
        linha="#d3dde4",
        borda="#b4c3cd",
        erro="#fbe0e0",
        aviso="#fbedc8",
        ok="#d7efe0",
        ia="#e6e2f7",
        alvo="#e1e9f4",
        botao="#14506f",
        letra="#ffffff",
        letra_aviso="#6b4a00",
        letra_ok="#17573a",
        campo="#ffffff",
    ),
    "escuro": dict(
        fundo="#1d2a35",
        tinta="#eef3f6",
        suave="#a9bac7",
        caixa="#2a3b49",
        linha="#3a4c5a",
        borda="#6d8799",
        erro="#5a242b",
        aviso="#51400f",
        ok="#1d4a36",
        ia="#332e57",
        alvo="#263d5c",
        botao="#7cc4ff",
        letra="#0d151c",
        letra_aviso="#ffd97a",
        letra_ok="#9be3bd",
        campo="#0f1820",
    ),
}
CSS = """
window.pop { background: transparent; }
.pop .balao { background: @fundo; border: 1px solid @borda; border-radius: 12px; }
.pop label { color: @tinta; font-size: 14px; }
.pop .suave, .pop .link label { color: @suave; font-size: 13px; }
.pop .nivel { font-weight: bold; }
.pop .resumo { font-size: 19px; font-weight: bold; }
.pop .nome { font-weight: bold; }
.pop .mono { font-family: monospace; font-size: 13px; }
.pop .caixa { background: @caixa; border-radius: 8px; padding: 10px 12px; }
.pop .faixa { background: @ia; border-radius: 8px; padding: 4px 6px 4px 12px; }
.pop .faixa.alvo { background: @alvo; }
.pop .erro { background: @erro; }
.pop .aviso { background: @aviso; }
.pop .ok { background: @ok; }
.pop .ia { background: @ia; }
.pop .gravidade { color: #ffffff; border-radius: 5px; padding: 1px 8px; font-weight: bold; font-size: 12px; }
.pop .gravidade0 { background: #7b1c2e; }
.pop .gravidade1 { background: #c0392b; }
.pop .gravidade2 { background: #8f5a00; }
.pop .gravidade3 { background: #2e7d4f; }
.pop .gravidade4 { background: #4f6b7d; }
.pop separator { background: @linha; min-height: 1px; }
.pop button {
  background: @caixa;
  background-image: none;
  border: 1px solid transparent;
  border-radius: 7px;
  box-shadow: none;
  text-shadow: none;
  padding: 5px 13px;
  min-height: 22px;
}
.pop button:hover { border-color: @botao; }
.pop button:focus { outline: 2px solid @botao; outline-offset: -2px; }
.pop button.forte { background: @botao; }
.pop button.forte label { color: @letra; font-weight: bold; }
.pop button.link, .pop button.abre { background: transparent; padding: 2px 4px; }
.pop button.abre { padding: 7px 2px; }
.pop button.link:hover label { color: @tinta; }
.pop .faixa.alvo button.link label { text-decoration-line: underline; }
.pop button.fixar { background: @campo; }
.pop .icone label { font-size: 17px; }
.pop button.cartao { padding: 8px 12px; }
.pop button.marcado { box-shadow: inset 0 0 0 2px @botao; }
.pop button.forte:disabled { background: @caixa; }
.pop button.marcado label { font-weight: bold; }
.pop button.quadro { border-radius: 9px; padding: 6px 1px; }
.pop button.quadro.aviso { background: @aviso; }
.pop button.quadro.ok { background: @ok; }
.pop .numero { font-size: 17px; font-weight: bold; }
.pop .legenda { font-size: 12px; }
.pop .contador { background: @caixa; border-radius: 9px; padding: 6px 1px; }
.pop .seletor { background: @caixa; border-radius: 9px; padding: 3px; }
.pop .seletor button { background: transparent; padding: 4px 6px; }
.pop .seletor button label { color: @suave; }
.pop .seletor button:checked { background: @campo; box-shadow: 0 1px 2px alpha(black, 0.25); }
.pop .seletor button:checked label { color: @tinta; font-weight: bold; }
.pop .etiqueta {
  background: @caixa;
  border-radius: 5px;
  padding: 2px 8px;
  font-size: 12px;
  font-weight: bold;
}
.pop .etiqueta.aviso { background: @aviso; color: @letra_aviso; }
.pop .etiqueta.ok { background: @ok; color: @letra_ok; }
.pop .etiqueta.versao { color: @botao; }
.pop .etiqueta.neutra { color: @suave; }
.pop button.mudanca { padding: 0; }
.pop .abas { border-bottom: 1px solid @linha; padding: 0 6px; }
.pop button.aba {
  background: transparent;
  border: 0;
  border-bottom: 3px solid transparent;
  border-radius: 0;
  padding: 4px 1px;
}
.pop button.aba label { color: @suave; font-size: 12px; }
.pop button.aba:hover label { color: @tinta; }
.pop button.aba.atual { border-bottom-color: @botao; }
.pop button.aba.atual label { color: @botao; font-weight: bold; }
.pop button:disabled label, .pop button.forte:disabled label { color: @suave; }
.pop textview, .pop textview text, .pop entry { background: @campo; color: @tinta; caret-color: @tinta; }
.pop textview { font-family: monospace; font-size: 13px; }
.pop .campo, .pop entry { border: 1px solid @borda; border-radius: 6px; box-shadow: none; }
.pop scrolledwindow, .pop viewport { background: transparent; }
.pop button.sublinhado label { text-decoration-line: underline; }
window.pop.mapa-grande { background: @fundo; }
.pop button.alterna:checked { background: @botao; }
.pop button.alterna:checked label { color: @letra; font-weight: bold; }
.pop.apresentacao label { font-size: 18px; }
.pop.apresentacao .suave, .pop.apresentacao .mono { font-size: 17px; }
.pop.apresentacao .resumo { font-size: 26px; }
"""
_estilo = Gtk.CssProvider()


def tema():
    """Nome do tema escolhido, ou claro."""
    escolhido = ler_cfg().get("tema")
    return escolhido if isinstance(escolhido, str) and escolhido in TEMAS else "claro"


def aplicar_tema(nome=None):
    """Aplica as cores do tema a todas as janelas."""
    cores = "".join(f"@define-color {k} {v};\n" for k, v in TEMAS[nome or tema()].items())
    _estilo.load_from_data((cores + CSS).encode())
    Gtk.StyleContext.add_provider_for_screen(
        Gdk.Screen.get_default(), _estilo, Gtk.STYLE_PROVIDER_PRIORITY_USER
    )
    for janela in Gtk.Window.list_toplevels():
        _redesenhar(janela)


def _redesenhar(w):
    """Desenha de novo cada peça. O mapa não muda só com o estilo, e a rolagem guarda a imagem antiga."""
    w.queue_draw()
    if isinstance(w, Gtk.Container):
        w.forall(_redesenhar)


def classes(w, *nomes):
    """Acrescenta classes de estilo a uma peça e a devolve."""
    for n in nomes:
        w.get_style_context().add_class(n)
    return w


def rotulo(texto, *nomes):
    """Texto que quebra linha sozinho, sem pôr hífen: em um comando, ele pareceria parte do texto."""
    r = Gtk.Label(
        label=texto,
        xalign=0,
        wrap=True,
        wrap_mode=Pango.WrapMode.WORD_CHAR,
        max_width_chars=8,
        hexpand=True,
    )
    atributos = Pango.AttrList()
    atributos.insert(Pango.attr_insert_hyphens_new(False))
    r.set_attributes(atributos)
    return classes(r, *nomes)


def botao(texto, acao, *nomes):
    """Botão que chama acao ao ser clicado."""
    b = classes(Gtk.Button(label=texto, valign=Gtk.Align.CENTER), *nomes)
    b.connect("clicked", acao)
    return b


def pilha(espaco=8, **k):
    """Caixa vertical."""
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=espaco, **k)


def bola(nivel, tam=12):
    """Bolinha com a cor do nível de contato."""
    b = Gtk.DrawingArea(width_request=tam, height_request=tam, valign=Gtk.Align.CENTER)
    cor = Gdk.RGBA()
    cor.parse(CORES[nivel])
    b.connect(
        "draw",
        lambda _, c: (
            (
                Gdk.cairo_set_source_rgba(c, cor),
                c.arc(tam / 2, tam / 2, tam / 2, 0, math.tau),
                c.fill(),
            )
            and False
        ),
    )
    return b
