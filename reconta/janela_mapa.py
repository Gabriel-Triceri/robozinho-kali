"""A janela grande do mapa da rede e as peças que ela divide com a aba Mapa do balão."""

import contextlib
import math
import os
import re

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk  # noqa: E402

import alvo_fixo  # noqa: E402
import desenho_mapa  # noqa: E402
import estilo  # noqa: E402
import mapa_rede  # noqa: E402
import por_servico  # noqa: E402
import progresso  # noqa: E402
from comum import BASE  # noqa: E402
from estilo import botao, classes, pilha, rotulo  # noqa: E402
from painel_comparar import contar, curto  # noqa: E402
from painel_portas import AUTORIZACAO, SO_O_COMECO, PainelPortas, frase_das_portas  # noqa: E402

NOME_IMAGEM = "mapa-da-rede.png"
MOSTRA_IPS = "A imagem mostra os endereços da rede. Ligue para mostrar a outras pessoas."
ANEL = "Verde: quanto já foi visto"
SO_O_MOSTRADO = "Conta só o que você mostrou ao Reconta. Máquinas que não responderam ficam de fora."
SEM_COMANDOS = "Os comandos mostram os IPs. Desligue Esconder IPs para ver."
PODE_SER = "Pode ser: "  # começo de um tipo com poucas pistas
LETRA, LETRA_GRANDE = 14, 20  # no uso normal e no modo apresentação
VERDE = estilo.CORES["passivo"]  # do anel e do certo
FOLGA = 6  # pixels em volta do círculo em que o clique ainda vale
LADO = 340  # largura do painel da direita
PROGRAMAS = {p["nome"] for p in BASE["produtos"]}
SERVICOS = {familia.get("curto", nome) for nome, familia in por_servico.FAMILIAS.values()}
VERSAO = re.compile(r"\d{1,9}(?:\.\d{1,9}){0,5}(?:p\d{1,3}|[a-z])?", re.A)


# ---- Textos ----


def frase_do_tipo(no):
    """ "Parece: Impressora". O tipo é sempre uma suposição, e a frase precisa dizer isso."""
    if no.voce:
        return "É este computador"
    if not no.tipo:
        return "Não sei dizer o tipo"
    return no.tipo if no.tipo.startswith(PODE_SER) else f"Parece: {no.tipo}"


def titulo_do_motivo(no):
    """ "Por que parece impressora"."""
    tipo = no.tipo.removeprefix(PODE_SER)
    return f"Por que parece {tipo[:1].lower()}{tipo[1:]}"


def programa_sem_nomes(b):
    """O programa de uma porta, só se for um dos conhecidos: em outro texto, pode estar o nome da máquina."""
    nome, _, versao = por_servico.programa(b).rpartition(" ")
    return f"{nome} {versao}" if nome in PROGRAMAS and VERSAO.fullmatch(versao) else ""


def servicos_da_maquina(no, esconder=False):
    """[(portas, Servico, nome curto, programa)], os que pedem cuidado primeiro."""
    grupos = {}
    for porta, b in no.portas.items():
        servico = por_servico._novo(*por_servico._familia(b), b)
        nome = por_servico.nome_curto(b)
        programa = programa_sem_nomes(b) if esconder else por_servico.programa(b)
        if esconder and nome.rstrip("?") not in SERVICOS:
            nome = ""
        portas = grupos.setdefault((servico.nome, nome, programa), ([], servico, nome, programa))[0]
        portas.append(porta)
    return sorted(grupos.values(), key=lambda g: not g[1].cuidado)


# ---- Salvar ----


def com_extensao(caminho):
    """O caminho, terminado em .png."""
    return caminho if caminho.lower().endswith(".png") else f"{caminho}.png"


def gravar_imagem(caminho, dados):
    """Grava a imagem, que só o usuário pode ler, e devolve o caminho. Lança OSError."""
    caminho = os.path.realpath(caminho)  # se for um atalho, grava no arquivo de verdade
    parte = f"{caminho}.{os.getpid()}.parte"  # se faltar espaço no meio, a imagem antiga continua inteira
    try:
        with open(parte, "xb", opener=lambda c, m: os.open(c, m, 0o600)) as f:
            f.write(dados)
        os.replace(parte, caminho)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(parte)
        raise
    return caminho


# ---- O que já foi visto ----


class Andamento:
    """O que já foi visto das máquinas de um mapa. Se a conta falhar, o mapa aparece sem ela."""

    def __init__(self, mapa, respostas=(), marcados=None):
        self.mapa, self.respostas = mapa, respostas
        self.marcados = set() if marcados is None else marcados  # {(endereço, passo)}, marcados à mão
        self._ouvintes = {}
        self._contar()

    def _contar(self):
        try:
            self.passos = progresso.calcular(self.respostas, self.mapa, self.marcados)
            self.faltas = progresso.resumo(self.passos)
            self.vistos = {m: progresso.vistos(passos) for m, passos in self.passos.items()}
        except Exception:  # um defeito aqui não pode esconder o mapa
            self.passos, self.faltas, self.vistos = {}, [], {}

    def frase(self, no):
        """ "Visto: 3 de 5", ou "" se não der para saber."""
        n = self.vistos.get(no.endereco)
        return "" if n is None else f"Visto: {n} de {len(progresso.NOMES)}"

    def servicos(self, no):
        """Os passos de cada serviço da máquina, ou [] se a conta falhar."""
        try:
            return progresso.servicos_para_olhar(self.respostas, no)
        except Exception:  # um defeito aqui não pode esconder a máquina
            return []

    def ouvir(self, nome, refazer):
        """Chama refazer() quando algo for marcado. O mesmo nome troca quem estava ouvindo."""
        self._ouvintes[nome] = refazer

    def esquecer(self, dono):
        """Uma janela fechou: as partes dela não são mais refeitas."""
        self._ouvintes = {n: f for n, f in self._ouvintes.items() if not n.startswith(f"{dono}: ")}

    def marcar(self, endereco, chave):
        """Marca um passo como visto, ou desmarca."""
        self.marcados.symmetric_difference_update({(endereco, chave)})
        self._contar()
        for refazer in list(self._ouvintes.values()):
            refazer()

    def falta_ver(self):
        """ "todas as portas em 6 máquinas e a versão em 3 máquinas", ou ""."""
        textos = [f.texto.removeprefix("Ver ").rstrip(".") for f in self.faltas]
        if len(textos) > 2:
            textos = [", ".join(textos[:-1]), textos[-1]]
        return " e ".join(textos)


# ---- Peças ----


class DesenhoDoMapa(Gtk.DrawingArea):
    """O mapa clicável. abrir recebe a máquina ou o grupo clicado."""

    def __init__(self, andamento, abrir, letra=13, esconder=False):
        super().__init__()
        mapa = andamento.mapa
        self.andamento, self.mapa, self.abrir = andamento, mapa, abrir
        self.letra, self.esconder = letra, esconder
        self.areas = []  # [(x, y, raio, No ou Grupo)] do último desenho
        self.set_has_tooltip(True)
        self.add_events(
            Gdk.EventMask.BUTTON_PRESS_MASK
            | Gdk.EventMask.POINTER_MOTION_MASK
            | Gdk.EventMask.LEAVE_NOTIFY_MASK
        )
        self.connect("draw", self._desenhar)
        self.connect("button-press-event", self._clique)
        self.connect("motion-notify-event", self._passou)
        self.connect("query-tooltip", self._dica)
        nome = f"Mapa com {contar(len(mapa.nos), 'máquina', 'máquinas')}"
        self.get_accessible().set_name(f"{nome}. Use Ver em lista para abrir cada uma")

    def mudar(self, **novos):
        """Troca letra ou esconder e desenha de novo."""
        for nome, valor in novos.items():
            setattr(self, nome, valor)
        self.trigger_tooltip_query()  # a dica aberta não pode continuar mostrando o IP
        self.queue_draw()

    def _desenhar(self, _, c):
        larg, alt = self.get_allocated_width(), self.get_allocated_height()
        cores = estilo.TEMAS[estilo.tema()]
        self.areas = desenho_mapa.desenhar(
            c, self.mapa, larg, alt, cores, self.esconder, self.letra, progresso=self.andamento.vistos
        )
        return False

    def achar(self, x, y):
        """A máquina ou o grupo neste ponto, ou None."""
        perto = [(math.hypot(x - cx, y - cy) - raio, i) for i, (cx, cy, raio, _) in enumerate(self.areas)]
        folga, i = min(perto, default=(math.inf, 0))
        return self.areas[i][3] if folga <= FOLGA else None

    def _clique(self, _, e):
        item = self.achar(e.x, e.y) if e.type == Gdk.EventType.BUTTON_PRESS and e.button == 1 else None
        if item:
            self.abrir(item)
        return bool(item)

    def _passou(self, _, e):
        nome = "pointer" if self.achar(e.x, e.y) else "default"
        self.get_window().set_cursor(Gdk.Cursor.new_from_name(self.get_display(), nome))
        return False

    def _dica(self, _, x, y, _teclado, dica):
        item = self.achar(x, y)
        if not item:
            return False
        if isinstance(item, mapa_rede.Grupo):
            dica.set_text(item.titulo)
        elif self.esconder:
            dica.set_text(mapa_rede.rotulos(self.mapa, True).get(item.endereco, ""))
        else:
            dica.set_text(item.endereco)
        return True


def _usar(c, cor):
    """Troca a cor do desenho."""
    rgba = Gdk.RGBA()
    rgba.parse(cor)
    Gdk.cairo_set_source_rgba(c, rgba)


def _circulo(c, meio, *aneis):
    """Círculos cheios no mesmo ponto. Cada um é (cor, raio)."""
    for cor, raio in aneis:
        _usar(c, cor)
        c.new_path()
        c.arc(meio, meio, raio, 0, math.tau)
        c.fill()


def _bolinha(desenhar):
    """Um desenho pequeno, da altura de uma linha."""
    b = Gtk.DrawingArea(width_request=14, height_request=14, valign=Gtk.Align.CENTER)
    b.connect("draw", lambda _, c: desenhar(c, estilo.TEMAS[estilo.tema()]) and False)
    return b


def bolinha_cuidado():
    """O círculo da legenda, igual ao das máquinas que pedem cuidado."""
    return _bolinha(lambda c, cores: _circulo(c, 7, (desenho_mapa.AMARELO, 7), (cores["aviso"], 5)))


def bolinha_anel():
    """O anel da legenda, igual ao que mostra quanto já foi visto."""

    def desenhar(c, cores):
        c.set_line_width(3)
        for cor, fim in ((cores["linha"], math.tau), (VERDE, math.tau * 0.6)):
            _usar(c, cor)
            c.arc(7, 7, 5.5, -math.pi / 2, fim - math.pi / 2)
            c.stroke()

    return _bolinha(desenhar)


def bolinha_passo(visto):
    """Um certo, ou um círculo vazio para o que falta. O leitor de tela diz qual."""

    def desenhar(c, cores):
        _circulo(c, 7, *(((VERDE, 7),) if visto else ((cores["borda"], 7), (cores["fundo"], 5.5))))
        if visto:
            _usar(c, "#ffffff")
            c.set_line_width(1.8)
            c.move_to(3.8, 7.2)
            c.line_to(6, 9.4)
            c.line_to(10.2, 4.8)
            c.stroke()

    b = _bolinha(desenhar)
    b.get_accessible().set_name("visto" if visto else "falta")
    return b


class PecasDoMapa:
    """O que o balão e a janela grande mostram igual. Quem usa precisa de por, mudou e PainelPortas."""

    def _legenda(self, andamento, onde):
        """O que o anel verde e o círculo amarelo querem dizer, se aparecerem."""
        cuidado = any(no.cuidado for no in andamento.mapa.nos)
        for mostrar, bolinha, texto in (
            (andamento.vistos, bolinha_anel, ANEL),
            (cuidado, bolinha_cuidado, desenho_mapa.CUIDADO),
        ):
            if mostrar:
                linha = Gtk.Box(spacing=8)
                linha.pack_start(bolinha(), False, False, 0)
                linha.pack_start(curto(texto, 1, "suave"), True, True, 0)
                self.por(linha, onde)

    def _viva(self, andamento, nome, onde, preencher):
        """Parte da tela que é refeita quando a pessoa marca algo como visto."""
        area = self.por(pilha(8), onde)

        def refazer():
            for w in area.get_children():
                area.remove(w)
            preencher(area)
            area.set_visible(bool(area.get_children()))
            self.mudou()

        andamento.ouvir(f"{type(self).__name__}: {nome}", refazer)
        refazer()

    def _copiavel(self, comando, onde):
        """Um comando com o botão Copiar."""

        def copiar(b):
            Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(comando, -1)
            b.set_label("Copiado")

        linha = Gtk.Box(spacing=8)
        linha.pack_start(rotulo(comando, "mono"), True, True, 0)
        linha.pack_end(botao("Copiar", copiar, "forte"), False, False, 0)
        self.por(linha, onde)

    def _avisar_publico(self, enderecos, onde):
        """Testar uma máquina da internet pede autorização."""
        if any(map(alvo_fixo.publico, enderecos)):
            caixa = self.por(classes(pilha(3), "caixa", "aviso"), onde)
            self.por(rotulo(AUTORIZACAO, "nome"), caixa)

    def _uma_falta(self, titulo, falta, onde):
        """Uma caixa com o que falta em várias máquinas e o comando que serve para todas."""
        caixa = self.por(classes(pilha(4), "caixa"), onde)
        if titulo:
            self.por(rotulo(titulo, "nome"), caixa)
        self.por(rotulo(f"{falta.texto.rstrip('.')}.", *([] if titulo else ["nome"])), caixa)
        self._avisar_publico(falta.enderecos, caixa)
        self._copiavel(falta.comando, caixa)

    def _passos(self, andamento, no, onde, esconder):
        """Os cinco passos de uma máquina. O que falta vem com o comando e pode ser marcado à mão."""
        botoes = {}

        def marcar(chave):
            andamento.marcar(no.endereco, chave)
            if chave in botoes:  # a lista foi refeita: quem usa o teclado continua no mesmo passo
                botoes[chave].grab_focus()

        def preencher(area):
            botoes.clear()
            passos = andamento.passos.get(no.endereco, [])
            if not passos:
                return
            self.por(rotulo(andamento.frase(no), "nome"), area)
            faltam = [p for p in passos if not p.visto]
            if not esconder and any(p.comando for p in faltam):
                self._avisar_publico([no.endereco], area)
            lista = self.por(pilha(0), area)
            for p in passos:
                self._um_passo(
                    p, (no.endereco, p.chave) in andamento.marcados, marcar, botoes, esconder, lista
                )
            if esconder and any(p.comando for p in faltam):
                self.por(rotulo(SEM_COMANDOS, "suave"), area)
            if faltam:
                self.por(rotulo("Já fez fora daqui? Marque como visto.", "suave"), area)

        self._viva(andamento, "passos", onde, preencher)

    def _olhar_servicos(self, passos, onde, esconder):
        """Uma linha que abre com o que falta olhar em cada serviço."""
        if esconder:  # o nome do passo vem de uma lista nossa, mas o resto pode citar a máquina
            passos = [progresso.Passo(p.chave, p.visto) for p in passos]
        if not passos:
            return
        titulo, quantos = "Olhar cada serviço", f"{progresso.vistos(passos)} de {len(passos)}"
        b, linha, dentro = classes(Gtk.Button(), "abre"), Gtk.Box(spacing=8), pilha(0, no_show_all=True)
        direita = classes(Gtk.Label(label=f"{quantos} ▸"), "suave")
        linha.pack_start(rotulo(titulo, "nome"), True, True, 0)
        linha.pack_end(direita, False, False, 0)
        b.add(linha)
        b.get_accessible().set_name(f"{titulo}: {quantos}")

        def alternar(*_):
            abrir = not dentro.get_visible()
            if abrir and not dentro.get_children():
                self._aos_poucos(passos, lambda p, d: self._um_passo(p, False, None, {}, esconder, d), dentro)
            dentro.set_visible(abrir)
            direita.set_text(f"{quantos} {'▾' if abrir else '▸'}")
            self.mudou()

        b.connect("clicked", alternar)
        for w in (Gtk.Separator(), b, dentro):
            self.por(w, onde)

    def _um_passo(self, p, marcado, marcar, botoes, esconder, onde):
        """Um passo com o certo ou o círculo. Sem marcar, não oferece marcar à mão."""
        nome = progresso.NOMES.get(p.chave, p.chave)
        grupo = pilha(4, margin_top=6, margin_bottom=6)
        linha = Gtk.Box(spacing=8)
        linha.pack_start(bolinha_passo(p.visto), False, False, 0)
        linha.pack_start(rotulo(nome, *([] if p.visto else ["nome"])), True, True, 0)
        if p.detalhe:
            linha.pack_end(classes(Gtk.Label(label=p.detalhe), "suave"), False, False, 0)
        self.por(linha, grupo)
        if p.comando and not p.visto and not esconder:
            self._copiavel(p.comando, grupo)
        if marcar and (marcado or not p.visto):
            texto = "Desfazer" if marcado else "Marcar como visto"
            b = self.por(botao(texto, lambda *_: marcar(p.chave), "link", "sublinhado"), grupo)
            b.set_halign(Gtk.Align.START)
            b.get_accessible().set_name(f"{texto}: {nome}")
            botoes[p.chave] = b
        self.por(Gtk.Separator(), onde)
        self.por(grupo, onde)

    def _lista_de_maquinas(self, andamento, nos, abrir, onde, esconder=False):
        """Uma linha para cada máquina, aos poucos. abrir recebe a máquina."""
        nomes = mapa_rede.rotulos(andamento.mapa, True) if esconder else {}

        def linha(no, d):
            nome, tipo, quantas = (
                nomes.get(no.endereco, no.endereco),
                frase_do_tipo(no),
                desenho_mapa._portas(no),
            )
            marca, visto = "cuidado" if no.cuidado else "", andamento.frase(no)
            b = classes(Gtk.Button(), "abre")
            direita = classes(Gtk.Label(label="▸"), "suave")
            b.add(
                self._duas_linhas(
                    nome, direita, ". ".join(filter(None, (tipo, quantas, visto))), marca, mono=not esconder
                )
            )
            b.get_accessible().set_name(", ".join(filter(None, (nome, marca, tipo, quantas, visto))))
            b.connect("clicked", lambda *_: abrir(no))
            self.por(Gtk.Separator(), d)
            self.por(b, d)

        self._aos_poucos(nos, linha, self.por(pilha(0), onde))

    def _ficha(self, andamento, no, onde, esconder=False):
        """Uma máquina: o que ela parece ser, as portas abertas e por que achamos isso."""
        topo, textos = Gtk.Box(spacing=12), pilha(2, valign=Gtk.Align.CENTER)
        topo.pack_start(self._icone(no), False, False, 0)
        nome = (
            mapa_rede.rotulos(andamento.mapa, True).get(no.endereco, "Máquina") if esconder else no.endereco
        )
        textos.pack_start(curto(nome, 3, "resumo"), False, False, 0)
        if no.nome and not esconder:
            textos.pack_start(curto(no.nome, 2, "suave"), False, False, 0)
        textos.pack_start(rotulo(frase_do_tipo(no), "suave"), False, False, 0)
        topo.pack_start(textos, True, True, 0)
        self.por(topo, onde)
        self._passos(andamento, no, onde, esconder)
        self._olhar_servicos(andamento.servicos(no), onde, esconder)
        grupos, ditos = servicos_da_maquina(no, esconder), set()
        lista = self.por(pilha(0), onde)
        self._aos_poucos(grupos, lambda g, d: self._linha_da_ficha(*g, ditos, d), lista)
        if not grupos:
            sem_portas = "O scan não olhou as portas desta máquina."
            texto = "Nenhuma porta foi confirmada como aberta." if no.viu_portas else sem_portas
            self.por(rotulo(texto), onde)
        elif any(nome.endswith("?") for _, _, nome, _ in grupos):
            self.por(rotulo("O ? marca um palpite pelo número da porta.", "suave"), onde)
        if no.tipo and no.motivos and not no.voce:
            motivos = "; ".join(no.motivos)
            caixa = self.por(classes(pilha(3), "caixa"), onde)
            self.por(rotulo(titulo_do_motivo(no), "nome"), caixa)
            self.por(rotulo(f"{motivos[:1].upper()}{motivos[1:]}. É uma suposição."), caixa)

    def _linha_da_ficha(self, portas, servico, nome, programa, ditos, onde):
        """As portas de um serviço. O texto que já apareceu em outra linha não se repete."""
        numeros = frase_das_portas(portas).partition(" ")[2]
        texto = "" if servico.texto in ditos else servico.texto
        ditos.add(servico.texto)
        texto = "\n".join(filter(None, (texto, programa)))
        direita = classes(Gtk.Label(label=nome), "suave")
        linha = self._duas_linhas(numeros, direita, texto, "cuidado" if servico.cuidado else "", mono=True)
        if not texto:
            linha.remove(linha.get_children()[1])
        linha.set_margin_top(7)
        linha.set_margin_bottom(7)
        self.por(Gtk.Separator(), onde)
        self.por(linha, onde)

    @staticmethod
    def _icone(no):
        """O desenho do tipo da máquina."""
        peca = Gtk.DrawingArea(width_request=48, height_request=48, valign=Gtk.Align.CENTER)

        def desenhar(_, c):
            cores = estilo.TEMAS[estilo.tema()]
            borda, tinta = cores["borda"], cores["botao"]
            _circulo(c, 24, (borda, 22), (cores["campo"], 20))
            _circulo(c, 24, (tinta, 0))  # a cor do ícone
            desenho_mapa.icone(c, no.icone, 24, 24, 21)
            return False

        peca.connect("draw", desenhar)
        return peca

    # ---- Salvar imagem ----

    def _pedir_imagem(self, andamento, area, esconder=False):
        """Mostra em area a escolha de esconder os IPs e o botão que pergunta o lugar. De novo, fecha."""
        if area.get_children():
            return self._esvaziar(area)
        escolha = Gtk.CheckButton(active=esconder)
        escolha.add(rotulo("Esconder IPs e nomes"))
        escolha.get_accessible().set_name("Esconder IPs e nomes")
        caixa = self.por(classes(pilha(8), "caixa"), area)
        self.por(rotulo(MOSTRA_IPS, "suave"), caixa)
        self.por(escolha, caixa)

        def escolher(_):
            self._lugar_da_imagem(andamento, escolha.get_active(), area)

        lugar = botao("Escolher onde salvar", escolher, "forte")
        lugar.set_halign(Gtk.Align.START)
        self.por(lugar, caixa)
        escolha.grab_focus()

    def _esvaziar(self, area):
        for w in area.get_children():
            area.remove(w)
        self.mudou()

    def _lugar_da_imagem(self, andamento, esconder, area):
        janela = Gtk.FileChooserNative.new(
            "Salvar imagem do mapa", self, Gtk.FileChooserAction.SAVE, "Salvar", "Cancelar"
        )
        janela.set_current_folder(GLib.get_home_dir())
        janela.set_current_name(NOME_IMAGEM)
        janela.set_do_overwrite_confirmation(True)
        escolhido = janela.get_filename() if janela.run() == Gtk.ResponseType.ACCEPT else None
        janela.destroy()
        if not escolhido:
            return
        caminho = com_extensao(escolhido)
        if caminho != escolhido and os.path.lexists(caminho):  # o diálogo só conferiu o nome sem .png
            self._esvaziar(area)
            caixa = self.por(classes(pilha(8), "caixa", "aviso"), area)
            self.por(rotulo("Já existe uma imagem com este nome", "nome"), caixa)
            self.por(rotulo(caminho, "mono"), caixa)
            linha = Gtk.Box(spacing=8)
            trocar = botao(
                "Trocar", lambda *_: self.salvar_imagem(andamento, caminho, esconder, area), "forte"
            )
            linha.pack_start(trocar, False, False, 0)
            linha.pack_start(botao("Cancelar", lambda *_: self._esvaziar(area), "link"), False, False, 0)
            self.por(linha, caixa)
            return
        self.salvar_imagem(andamento, caminho, esconder, area)

    def salvar_imagem(self, andamento, caminho, esconder, area):
        """Grava a imagem e conta em area onde ela ficou, ou por que não deu."""
        self._esvaziar(area)
        try:
            imagem = desenho_mapa.png(andamento.mapa, esconder=esconder, progresso=andamento.vistos)
            caminho = gravar_imagem(caminho, imagem)
        except OSError:
            caixa = self.por(classes(pilha(3), "caixa", "aviso"), area)
            self.por(rotulo("Não consegui salvar", "nome"), caixa)
            texto = "Escolha outra pasta. Confira também se você pode gravar nela e se há espaço no disco."
            self.por(rotulo(texto), caixa)
            return
        caixa = self.por(classes(pilha(3), "caixa", "ok"), area)
        self.por(rotulo("Imagem salva", "nome"), caixa)
        self.por(rotulo(caminho, "mono"), caixa)


# ---- A janela ----


class JanelaMapa(PecasDoMapa, PainelPortas, Gtk.Window):
    """O mapa em uma janela própria, que continua aberta quando a resposta do balão muda."""

    def __init__(self, andamento, titulo):
        super().__init__(title="Mapa da rede")
        classes(self, "pop", "mapa-grande")
        mapa = andamento.mapa
        self.andamento, self.mapa = andamento, mapa
        self.apresentando = self.tela_cheia = False
        self._aberto = None  # função que preenche o painel da direita
        tela = Gdk.Display.get_default().get_monitor(0).get_workarea()
        self.set_default_size(min(1100, tela.width - 60), min(700, tela.height - 60))
        self.connect("key-press-event", self._tecla)
        self.connect("window-state-event", self._mudou_estado)
        self.connect("destroy", self._fechou)
        self.ao_reservar = lambda: None  # chamada quando a janela passa a ser reservada

        fora = pilha(8, margin_start=16, margin_end=16, margin_top=12, margin_bottom=12)
        self.add(fora)
        topo = Gtk.Box(spacing=8)
        textos = pilha(0, valign=Gtk.Align.CENTER)
        self.por(curto("Mapa da rede", 1, "resumo"), textos)
        self.por(curto(titulo, 1, "suave"), textos)
        topo.pack_start(textos, True, True, 0)
        self.area_salvar = pilha(0)
        self.b_apresentar = botao("Modo apresentação", lambda *_: self.apresentar(not self.apresentando))
        self.b_esconder = classes(Gtk.ToggleButton(label="Esconder IPs", valign=Gtk.Align.CENTER), "alterna")
        self.b_esconder.connect("toggled", lambda *_: self._mudou_esconder())
        salvar = botao("Salvar imagem", lambda *_: self._salvar_daqui())
        lista = botao("Ver em lista", lambda *_: self.abrir_lista())
        for b in (lista, salvar, self.b_esconder, self.b_apresentar):
            topo.pack_start(b, False, False, 0)
        self.por(topo, fora)
        self.por(self.area_salvar, fora)
        if mapa.cortado:
            self.por(rotulo(SO_O_COMECO, "suave"), fora)

        self._viva(andamento, "faixa", fora, self._faixa)
        meio = Gtk.Box(spacing=16)
        self.desenho = DesenhoDoMapa(andamento, self.abrir, LETRA)
        meio.pack_start(self.desenho, True, True, 0)
        self.rolagem = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER, no_show_all=True)
        self.rolagem.set_hexpand(False)  # quem cresce é o mapa
        self.rolagem.set_size_request(LADO, -1)
        self.lado = pilha(10, margin_end=12)
        self.rolagem.add(self.lado)
        meio.pack_start(self.rolagem, False, False, 0)
        fora.pack_start(meio, True, True, 0)

        pe = pilha(2, margin_end=70)  # o ícone flutuante costuma ficar neste canto
        self._legenda(andamento, pe)
        frases = [*desenho_mapa.LEGENDA, *([SO_O_MOSTRADO] if andamento.vistos else [])]
        self.por(curto(" ".join(frases), 2, "suave"), pe)
        self.por(pe, fora)
        fora.show_all()
        self.desenho.set_size_request(320, 260)
        andamento.ouvir("JanelaMapa: desenho", self.desenho.queue_draw)

    def por(self, w, onde):
        """Acrescenta uma peça."""
        onde.pack_start(w, False, False, 0)
        w.show_all()
        return w

    def mudou(self):
        """No balão, recalcula a altura. Aqui o GTK já cuida disso."""

    def _faixa(self, area):
        """O que falta ver, em uma linha, com o botão que abre os comandos."""
        if texto := self.andamento.falta_ver():
            linha = classes(Gtk.Box(spacing=12), "faixa", "alvo")
            linha.pack_start(curto(f"Falta ver: {texto}.", 2), True, True, 0)
            linha.pack_end(
                botao("Ver os comandos", lambda *_: self.abrir_comandos(), "forte"), False, False, 0
            )
            self.por(linha, area)

    # ---- Painel da direita ----

    def abrir_comandos(self):
        """Mostra ao lado o comando de cada coisa que falta."""
        self._mostrar_lado(
            lambda esconder: self._viva(
                self.andamento, "comandos", self.lado, lambda area: self._comandos(area, esconder)
            )
        )

    def _comandos(self, area, esconder):
        self.por(rotulo("O que falta ver", "resumo"), area)
        if esconder:
            self.por(rotulo(SEM_COMANDOS), area)
            return
        for falta in self.andamento.faltas:
            self._uma_falta("", falta, area)
        if not self.andamento.faltas:
            self.por(rotulo("Nada mais aqui."), area)

    def abrir(self, item, no_grupo=None):
        """Mostra ao lado a máquina ou o grupo."""
        if isinstance(item, mapa_rede.Grupo):
            self._mostrar_lado(lambda esconder: self._preencher_lista(item.titulo, item.nos, item, esconder))
        else:
            voltar = ("◂ Grupo", lambda *_: self.abrir(no_grupo)) if no_grupo else None
            self._mostrar_lado(
                lambda esconder: self._ficha(self.andamento, item, self.lado, esconder), voltar
            )

    def abrir_lista(self):
        """Mostra ao lado todas as máquinas, para quem usa o teclado."""
        nos = self.mapa.nos
        self._mostrar_lado(lambda esconder: self._preencher_lista("Todas as máquinas", nos, None, esconder))

    def _preencher_lista(self, titulo, nos, grupo, esconder):
        self.por(curto(titulo, 3, "resumo"), self.lado)
        self._lista_de_maquinas(self.andamento, nos, lambda no: self.abrir(no, grupo), self.lado, esconder)

    def _mostrar_lado(self, preencher, voltar=None):
        self._aberto = preencher, voltar
        self._refazer_lado()
        self.lado.get_children()[0].child_focus(Gtk.DirectionType.TAB_FORWARD)

    def _refazer_lado(self):
        for w in self.lado.get_children():
            self.lado.remove(w)
        if self._aberto:
            preencher, voltar = self._aberto
            linha = Gtk.Box()
            if voltar:
                linha.pack_start(botao(*voltar, "link"), False, False, 0)
            linha.pack_end(botao("Fechar", lambda *_: self._fechar_lado(), "link"), False, False, 0)
            self.por(linha, self.lado)
            preencher(self.b_esconder.get_active())
            self.lado.show()
            self.rolagem.get_vadjustment().set_value(0)
        self.rolagem.set_visible(bool(self._aberto))

    def _fechar_lado(self):
        self._aberto = None
        self._refazer_lado()

    # ---- Esconder, apresentar e teclas ----

    def _salvar_daqui(self):
        """Pede o lugar da imagem. Se os IPs estão escondidos aqui, a escolha já vem ligada."""
        self._pedir_imagem(self.andamento, self.area_salvar, self.b_esconder.get_active())

    @property
    def reservada(self):
        """A pessoa está apresentando ou escondeu os IPs? Nada com IP pode aparecer por cima."""
        return self.apresentando or self.b_esconder.get_active()

    def _fechou(self, *_):
        """Solta o que prenderia a janela na memória."""
        self.andamento.esquecer("JanelaMapa")
        self._fechar_lado()
        self.ao_reservar = lambda: None

    def _mudou_esconder(self):
        if self.reservada:
            self.ao_reservar()
        self.desenho.mudar(esconder=self.b_esconder.get_active())
        self._refazer_lado()

    def apresentar(self, sim):
        """Liga ou desliga a tela cheia com letra maior. Não muda a escolha de esconder os IPs."""
        self.apresentando = sim
        if sim:
            self.ao_reservar()
        contexto = self.get_style_context()
        (contexto.add_class if sim else contexto.remove_class)("apresentacao")
        self.b_apresentar.set_label("Sair da apresentação" if sim else "Modo apresentação")
        self.desenho.mudar(letra=LETRA_GRANDE if sim else LETRA)
        (self.fullscreen if sim else self.unfullscreen)()

    def _mudou_estado(self, _, e):
        self.tela_cheia = bool(e.new_window_state & Gdk.WindowState.FULLSCREEN)
        return False

    def _tecla(self, _, e):
        """Esc sai da apresentação e depois fecha. F11 liga e desliga a tela cheia."""
        if e.keyval not in (Gdk.KEY_Escape, Gdk.KEY_F11):
            return False
        if self.apresentando:
            self.apresentar(False)
        elif e.keyval == Gdk.KEY_Escape:
            self.destroy()
        else:
            (self.unfullscreen if self.tela_cheia else self.fullscreen)()
        return True
