"""Parte do balão com a aba Mapa, a máquina aberta e a janela grande."""

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402

import alvo_fixo  # noqa: E402
import desenho_mapa  # noqa: E402
import mapa_rede  # noqa: E402
import por_servico  # noqa: E402
from estilo import botao, pilha, rotulo  # noqa: E402
from janela_mapa import SO_O_MOSTRADO, Andamento, DesenhoDoMapa, JanelaMapa, PecasDoMapa  # noqa: E402
from painel_comparar import contar, curto  # noqa: E402
from painel_portas import SO_O_COMECO  # noqa: E402

ALTURA = 318  # do desenho, em cada rede


def frase_do_total(mapa, r):
    """ "7 máquinas responderam". Com -Pn, o nmap trata como ligada até a que não respondeu."""
    quantas = contar(len(mapa.nos), "máquina", "máquinas")
    certas = all(no.portas for no in mapa.nos)
    sem_ping = any(b["titulo"].startswith(("-Pn", "-P0", "-PN")) for b in r["blocos"])
    if mapa.cortado or (sem_ping and not certas):
        return f"{quantas} no mapa"
    return f"{quantas} responderam"  # um mapa tem sempre duas ou mais


class PainelMapa(PecasDoMapa):
    """Métodos do mapa usados pela classe Balao."""

    janela_mapa = None  # a janela grande, uma só
    _voltar = False  # o balão estava aberto e deve voltar quando a janela grande fechar
    _marcados = None  # {(endereço, passo)} marcados à mão, enquanto não há investigação
    _maquinas = frozenset()  # as máquinas das respostas a que essas marcas valem
    _area_estudar = None  # onde fica o botão da máquina aberta

    def mostrar_mapa(self, mapa, r, onde):
        """Preenche a aba Mapa: o desenho clicável, a lista das máquinas e os botões."""
        andamento = self._andamento(mapa, r)
        if mapa.cortado:
            self.por(rotulo(SO_O_COMECO, "suave"), onde)

        def abrir(item):
            self._abrir_no_mapa(andamento, item, onde, "◂ Mapa")

        desenho = DesenhoDoMapa(andamento, abrir)
        desenho.set_size_request(-1, ALTURA * min(len(mapa.redes), desenho_mapa.MAX_REDES))
        andamento.ouvir("Balao: desenho", desenho.queue_draw)
        self.por(desenho, onde)
        self._legenda(andamento, onde)
        self._viva(andamento, "proximo", onde, lambda area: self._proximo_passo(andamento, area))
        area = pilha(0)
        self._botoes(
            ("Ver grande", lambda: self._ver_grande(andamento, r), "forte"),
            ("Salvar imagem", lambda: self._pedir_imagem(andamento, area)),
            onde=onde,
        )
        self.por(area, onde)
        self.abre("Ver em lista", lambda d: self._lista_de_maquinas(andamento, mapa.nos, abrir, d), onde=onde)
        if andamento.vistos:
            self.por(rotulo(SO_O_MOSTRADO, "suave"), onde)
            if not self.investigacao:
                texto = "Para juntar vários scans, comece uma investigação."
                self.por(rotulo(texto, "suave"), onde)
        if self.investigacao:
            self.por(rotulo("O mapa também entra no relatório.", "suave"), onde)

    def _andamento(self, mapa, r):
        """O que já foi visto destas máquinas: pela tela e, se houver, pela investigação aberta."""
        inv = self.investigacao
        respostas = [item.r for item in inv.itens if item.r] if inv else []
        if not any(outra is r for outra in respostas):
            respostas.append(r)
        if not inv and self._marcados is None:
            self._marcados = set()
        return Andamento(mapa, respostas, inv.marcados if inv else self._marcados)

    def conferir_marcas(self, r):
        """Chamada a cada resposta. As marcas não valem para outra rede, e passam para a investigação."""
        maquinas = set(por_servico.nomes_das_maquinas(r))
        if mapa := r.get("mapa"):
            maquinas |= {no.endereco for no in mapa.nos}
        if maquinas and self._maquinas.isdisjoint(maquinas):
            self._marcados, self._maquinas = None, frozenset()
        self._maquinas |= maquinas
        if self.investigacao and self._marcados is not None:
            self._marcados |= self.investigacao.marcados
            self.investigacao.marcados = self._marcados  # o mesmo conjunto: a janela grande pode estar usando
            self._marcados = None

    def _proximo_passo(self, andamento, onde):
        """O comando mais útil agora, e os outros em uma linha que abre."""
        if not andamento.faltas:
            return
        primeira, *outras = andamento.faltas
        self._uma_falta("Próximo passo", primeira, onde)
        if outras:

            def listar(d):
                for falta in outras:
                    self._uma_falta("", falta, d)

            self.abre("O que mais falta", listar, str(len(outras)), onde)

    def _abrir_no_mapa(self, andamento, item, onde, voltar_para):
        """Troca o conteúdo de onde pela máquina ou pelo grupo. Voltar devolve tudo no mesmo lugar."""
        escondidos = [w for w in onde.get_children() if w.get_visible()]
        rolagem, foco = self.rolagem.get_vadjustment(), self.get_focus()
        altura = rolagem.get_value()
        for w in escondidos:
            w.hide()
        tela = self.por(pilha(10), onde)

        def voltar(*_):
            onde.remove(tela)
            for w in escondidos:
                w.show()
            if foco and foco.get_mapped():
                foco.grab_focus()
            self.mudou()
            GLib.idle_add(lambda: rolagem.set_value(altura) and False)

        b = self.por(botao(voltar_para, voltar, "link"), tela)
        b.set_halign(Gtk.Align.START)
        b.get_accessible().set_name(f"Voltar para {voltar_para.removeprefix('◂ ')}")
        if isinstance(item, mapa_rede.Grupo):
            self.por(curto(item.titulo, 3, "resumo"), tela)
            self._lista_de_maquinas(
                andamento, item.nos, lambda no: self._abrir_no_mapa(andamento, no, tela, "◂ Grupo"), tela
            )
        else:
            self._ficha(andamento, item, tela)
            self._oferecer_estudar(item, tela)
        b.grab_focus()
        rolagem.set_value(0)

    def _oferecer_estudar(self, no, onde):
        """O botão que fixa a máquina como alvo. Some quando ela já é o alvo."""
        if no.voce or alvo_fixo.e_rede(no.endereco):  # e_rede também recusa localhost e nomes estranhos
            return

        def preencher(area):
            alvo = self.alvo
            if not alvo or no.endereco not in {str(alvo), *map(str, getattr(alvo, "enderecos", ()))}:
                fixar = alvo_fixo.Alvo(no.endereco)
                self._botoes(("Estudar esta", lambda: self.fixar_alvo(fixar), "forte"), onde=area)

        area = self.por(pilha(0), onde)
        # só a última máquina aberta é refeita quando o alvo muda
        self._areas = [(a, p) for a, p in self._areas if a is not self._area_estudar] + [(area, preencher)]
        self._area_estudar = area
        self._refazer(area, preencher)

    def _ver_grande(self, andamento, r):
        """Abre a janela grande, ou só a traz para a frente. O balão, que ficaria por cima, se esconde."""
        if self.janela_mapa and self.janela_mapa.andamento is not andamento:
            self.janela_mapa.destroy()
        if not self.janela_mapa:
            self.janela_mapa = JanelaMapa(andamento, frase_do_total(andamento.mapa, r))
            self.janela_mapa.connect("destroy", self._fechou_a_grande)
            self.janela_mapa.ao_reservar = self._dar_lugar
        self._dar_lugar()
        self.janela_mapa.present()

    def _dar_lugar(self):
        """Esconde o balão até a janela grande fechar."""
        if self.get_visible():
            self._voltar = True
            self.hide()

    def _fechou_a_grande(self, janela):
        if self.janela_mapa is janela:
            self.janela_mapa = None
            if self._voltar:
                self.icone.abrir()

    def mapa_reservado(self):
        """A janela grande está em apresentação ou com os IPs escondidos? Então o balão não pode aparecer."""
        return bool(self.janela_mapa) and self.janela_mapa.reservada

    def pode_abrir(self):
        """O ícone pergunta antes de mostrar ou trocar o balão. Se não puder, a janela grande vem à frente."""
        if self.mapa_reservado():
            self.janela_mapa.present()
            return False
        self._voltar = False  # a partir daqui, quem decide se o balão fica aberto é a pessoa
        return True
