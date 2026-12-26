"""Aba Mapa e janela grande (0.24), com a interface de verdade."""

import gc
import os
import stat
import tempfile
import time
import unittest
import weakref
from pathlib import Path
from unittest import mock

import base
import config
import mapa_rede
import progresso
from investigacao import Investigacao

try:
    import gi

    for biblioteca, versao in (("Gdk", "3.0"), ("Gtk", "3.0")):
        gi.require_version(biblioteca, versao)
    from gi.repository import Gdk, Gtk

    import alvo_fixo
    import estilo
    import janela_mapa
    from balao import LARG, Balao
    from painel_mapa import frase_do_total
    from painel_portas import SO_O_COMECO
    from reconta import Icone

    TEM_TELA = Gdk.Display.get_default() is not None
except (ImportError, ValueError):  # Python sem GTK
    TEM_TELA = False

LINUX, WINDOWS, NADA = "192.168.56.101", "192.168.56.110", "192.168.56.130"
SETE = f"""$ nmap -sV 192.168.56.0/24
Nmap scan report for 192.168.56.1
PORT STATE SERVICE VERSION
80/tcp open http MikroTik RouterOS webfig
8291/tcp open unknown
Nmap scan report for srv-joao.lab ({LINUX})
PORT STATE SERVICE VERSION
22/tcp open ssh OpenSSH 9.6p1 Debian 3 (protocol 2.0)
139/tcp open netbios-ssn Samba smbd 4.17.12-Debian (workgroup: JOAO)
445/tcp open netbios-ssn Samba smbd 4.17.12-Debian (workgroup: JOAO)
8080/tcp open http srv-joao painel interno
9999/tcp open srv-joao
Nmap scan report for 192.168.56.102
PORT STATE SERVICE VERSION
5432/tcp open postgresql PostgreSQL DB 15.3
Nmap scan report for 192.168.56.105
PORT STATE SERVICE
515/tcp open printer
9100/tcp open jetdirect
Nmap scan report for {WINDOWS}
PORT STATE SERVICE VERSION
135/tcp open msrpc Microsoft Windows RPC
139/tcp open netbios-ssn Microsoft Windows netbios-ssn
445/tcp open microsoft-ds?
3389/tcp open ms-wbt-server Microsoft Terminal Services
Nmap scan report for 192.168.56.120
PORT STATE SERVICE VERSION
554/tcp open rtsp Hikvision
Nmap scan report for {NADA}
Host is up (0.00036s latency).
Not shown: 1000 closed tcp ports (reset)"""


def pecas(onde, tipo):
    """Todas as peças visíveis de um tipo, em qualquer profundidade."""
    if not onde.get_visible():
        return []
    achadas = [onde] if isinstance(onde, tipo) else []
    if isinstance(onde, Gtk.Container):
        for filha in onde.get_children():
            achadas += pecas(filha, tipo)
    return achadas


def esperar():
    """Deixa o GTK terminar o que está na fila."""
    while Gtk.events_pending():
        Gtk.main_iteration()


def textos(onde):
    """O que está escrito na tela."""
    return [x.get_text() for x in pecas(onde, Gtk.Label)]


def clicar(onde, comeco):
    """Clica no primeiro botão com este nome."""
    nomes = [(b.get_accessible().get_name() or b.get_label() or "", b) for b in pecas(onde, Gtk.Button)]
    next(b for nome, b in nomes if nome.startswith(comeco)).clicked()
    esperar()


def tecla(janela, valor):
    """Aperta uma tecla na janela grande."""
    janela._tecla(janela, mock.Mock(keyval=valor))
    esperar()


@unittest.skipUnless(TEM_TELA, "sem interface gráfica")
class AbaMapa(unittest.TestCase):
    """Usa preferências e imagens em uma pasta temporária."""

    def setUp(self):
        pasta = tempfile.TemporaryDirectory()
        self.addCleanup(pasta.cleanup)
        self.pasta = Path(pasta.name)
        troca = mock.patch.object(config, "CFG", self.pasta / "config.json")
        troca.start()
        self.addCleanup(troca.stop)
        self.balao = Balao(mock.Mock(**{"altura_livre.return_value": 800}))
        self.addCleanup(self.balao.destroy)
        self.addCleanup(lambda: self.balao.janela_mapa and self.balao.janela_mapa.destroy())

    def abrir(self, texto=SETE):
        """Monta só a aba Mapa de um resultado."""
        r = base.explicar(texto, base.LAB)
        mapa = mapa_rede.montar(r, base.LAB)
        self.balao.limpar()
        self.balao.mostrar_mapa(mapa, r, self.balao.saida)
        esperar()
        return mapa, r

    def grande(self, texto=SETE):
        self.abrir(texto)
        clicar(self.balao.saida, "Ver grande")
        return self.balao.janela_mapa

    def test_lista_faz_o_mesmo_que_o_clique(self):
        mapa, _ = self.abrir()
        clicar(self.balao.saida, "Ver em lista")
        clicar(self.balao.saida, WINDOWS)
        pela_lista = textos(self.balao.saida)
        for esperado in (WINDOWS, "Parece: Computador Windows", "3389", "cuidado", "Estudar esta"):
            self.assertIn(esperado, pela_lista)
        self.assertIn("Por que parece computador Windows", pela_lista)
        self.assertTrue(any(t.endswith("É uma suposição.") for t in pela_lista))
        self.assertNotIn("Ver grande", pela_lista)
        clicar(self.balao.saida, "Voltar para Mapa")
        self.assertIn("Ver grande", textos(self.balao.saida))
        desenho = next(d for d in pecas(self.balao.saida, janela_mapa.DesenhoDoMapa))
        desenho.areas = [(50, 50, 20, next(no for no in mapa.nos if no.endereco == WINDOWS))]
        clique = mock.Mock(x=55, y=45, button=1, type=Gdk.EventType.BUTTON_PRESS)
        self.assertTrue(desenho._clique(desenho, clique))
        self.assertEqual(textos(self.balao.saida), pela_lista)
        self.assertIsNotNone(desenho.achar(74, 50))  # um pouco fora do círculo
        self.assertIsNone(desenho.achar(80, 80))

    def test_sem_pistas_e_palpite(self):
        self.abrir()
        clicar(self.balao.saida, "Ver em lista")
        clicar(self.balao.saida, NADA)
        achados = textos(self.balao.saida)
        self.assertIn("Não sei dizer o tipo", achados)
        self.assertIn("Nenhuma porta foi confirmada como aberta.", achados)
        self.assertFalse(any("suposição" in t for t in achados))
        self.balao._ficha(janela_mapa.Andamento(mapa_rede.Mapa([], [])), mapa_rede.No("a"), self.balao.saida)
        self.assertIn("O scan não olhou as portas desta máquina.", textos(self.balao.saida))
        no = mapa_rede.No("a", tipo="Pode ser: impressora")
        self.assertEqual(janela_mapa.frase_do_tipo(no), "Pode ser: impressora")
        self.assertEqual(janela_mapa.titulo_do_motivo(no), "Por que parece impressora")

    def test_estudar_esta(self):
        self.abrir()
        clicar(self.balao.saida, "Ver em lista")
        clicar(self.balao.saida, LINUX)
        clicar(self.balao.saida, "Estudar esta")
        self.assertEqual(self.balao.alvo, LINUX)
        self.assertIsInstance(self.balao.alvo, alvo_fixo.Alvo)
        self.assertNotIn("Estudar esta", textos(self.balao.saida))
        self.balao.fixar_alvo(None)
        self.assertIn("Estudar esta", textos(self.balao.saida))

    def test_estudar_nao_aparece_sem_poder_fixar(self):
        com_nome = alvo_fixo.Alvo("srv.lab")
        com_nome.enderecos = (LINUX,)
        for no, alvo, aparece in (
            (mapa_rede.No(LINUX), None, True),
            (mapa_rede.No(LINUX), com_nome, False),
            (mapa_rede.No(LINUX, voce=True), None, False),
            (mapa_rede.No("127.0.0.1"), None, False),
            (mapa_rede.No("a;reboot"), None, False),
        ):
            with self.subTest(no=no.endereco, alvo=alvo):
                self.balao.limpar()
                self.balao.alvo = alvo
                self.balao._oferecer_estudar(no, self.balao.saida)
                self.assertEqual("Estudar esta" in textos(self.balao.saida), aparece)

    def test_grupo_e_trezentas_maquinas(self):
        maquinas = "\n".join(
            f"Nmap scan report for 10.0.{i // 200}.{i % 200 + 1}\nPORT STATE SERVICE\n9100/tcp open jetdirect"
            for i in range(300)
        )
        comeco = time.monotonic()
        mapa, _ = self.abrir(f"$ nmap 10.0.0.0/16\n{maquinas}")
        clicar(self.balao.saida, "Ver em lista")
        self.assertLess(time.monotonic() - comeco, 4)
        linhas = [
            b for b in pecas(self.balao.saida, Gtk.Button) if "Impressora" in b.get_accessible().get_name()
        ]
        self.assertEqual(len(linhas), 30)
        self.assertLessEqual(self.balao.saida.get_preferred_width()[0], LARG)
        grupo = next(i for rede in mapa.redes for i in rede.itens if isinstance(i, mapa_rede.Grupo))
        next(iter(pecas(self.balao.saida, janela_mapa.DesenhoDoMapa))).abrir(grupo)
        esperar()
        self.assertIn(grupo.titulo, textos(self.balao.saida))
        clicar(self.balao.saida, grupo.nos[0].endereco)
        clicar(self.balao.saida, "Voltar para Grupo")
        clicar(self.balao.saida, "Voltar para Mapa")
        self.assertIn("Ver grande", textos(self.balao.saida))

    def test_frases_do_topo(self):
        mapa, r = self.abrir()
        self.assertEqual(frase_do_total(mapa, r), "7 máquinas responderam")
        self.assertEqual(frase_do_total(*self.abrir(SETE.replace("-sV", "-Pn -sV"))), "7 máquinas no mapa")
        self.assertNotIn(SO_O_COMECO, textos(self.balao.saida))
        self.assertNotIn("O mapa também entra no relatório.", textos(self.balao.saida))
        mapa.cortado, self.balao.investigacao = True, mock.Mock(nome="x", itens=[])
        self.balao.mostrar_mapa(mapa, r, self.balao.saida)
        self.assertIn(SO_O_COMECO, textos(self.balao.saida))
        self.assertIn("O mapa também entra no relatório.", textos(self.balao.saida))
        self.balao.investigacao = None

    def test_janela_unica_e_independente(self):
        janela = self.grande()
        clicar(self.balao.saida, "Ver grande")
        self.assertIs(self.balao.janela_mapa, janela)
        self.balao.explicar_texto("nmap 10.0.0.5")
        self.assertIs(self.balao.janela_mapa, janela)
        self.assertEqual(len(janela.mapa.nos), 7)
        self.assertIsNot(self.grande(SETE.replace("192.168.56", "10.1.1")), janela)
        minimo = self.balao.janela_mapa.get_preferred_size()[0]
        self.assertLessEqual(minimo.width, 1000)
        self.assertLessEqual(minimo.height, 580)
        tecla(self.balao.janela_mapa, Gdk.KEY_Escape)
        self.assertIsNone(self.balao.janela_mapa)

    def test_esconder_nao_deixa_nada(self):
        janela = self.grande()
        clicar(janela, "Ver em lista")
        clicar(janela, LINUX)
        self.assertTrue(any("srv-joao" in t for t in textos(janela)))
        janela.b_esconder.set_active(True)
        esperar()

        def conferir():
            nomes = [b.get_accessible().get_name() or "" for b in pecas(janela, Gtk.Button)]
            tudo = " ".join(textos(janela) + nomes)
            for segredo in ("192.168", "joao", "JOAO", ".101"):
                self.assertNotIn(segredo, tudo)
            self.assertIn("Máquina 2", tudo)

        conferir()
        clicar(janela, "Salvar imagem")
        self.assertTrue(pecas(janela.area_salvar, Gtk.CheckButton)[0].get_active())
        clicar(janela, "Salvar imagem")
        self.assertIn("Samba 4.17.12", " ".join(textos(janela)))
        clicar(janela, "Ver em lista")
        conferir()

    def test_apresentacao_e_esc(self):
        janela = self.grande()
        clicar(janela, "Modo apresentação")
        self.assertFalse(janela.b_esconder.get_active())
        self.assertEqual(janela.desenho.letra, janela_mapa.LETRA_GRANDE)
        tecla(janela, Gdk.KEY_Escape)
        self.assertIs(self.balao.janela_mapa, janela)
        self.assertEqual(janela.desenho.letra, janela_mapa.LETRA)
        tecla(janela, Gdk.KEY_Escape)
        self.assertIsNone(self.balao.janela_mapa)

    def test_salvar_imagem(self):
        self.abrir()
        clicar(self.balao.saida, "Salvar imagem")
        self.assertFalse(pecas(self.balao.saida, Gtk.CheckButton)[0].get_active())
        self.assertIn(janela_mapa.MOSTRA_IPS, textos(self.balao.saida))
        existe = self.pasta / "outro.png"
        existe.write_bytes(b"antigo")
        for escolhido, esconder in ((self.pasta / "mapa", True), (self.pasta / "outro", False)):
            dialogo = mock.Mock(
                **{"run.return_value": Gtk.ResponseType.ACCEPT, "get_filename.return_value": str(escolhido)}
            )
            pecas(self.balao.saida, Gtk.CheckButton)[0].set_active(esconder)
            with (
                mock.patch.object(Gtk.FileChooserNative, "new", return_value=dialogo),
                mock.patch("desenho_mapa.png", return_value=b"imagem") as png,
            ):
                clicar(self.balao.saida, "Escolher onde salvar")
                dialogo.set_current_name.assert_called_with("mapa-da-rede.png")
                if escolhido.name == "outro":  # o diálogo não viu que outro.png já existia
                    self.assertEqual(existe.read_bytes(), b"antigo")
                    clicar(self.balao.saida, "Trocar")
            self.assertEqual(png.call_args.kwargs, {"esconder": esconder, "progresso": mock.ANY})
            salvo = Path(f"{escolhido}.png")
            self.assertEqual(salvo.read_bytes(), b"imagem")
            self.assertEqual(stat.S_IMODE(salvo.stat().st_mode), 0o600)
            self.assertIn(str(salvo), textos(self.balao.saida))
            clicar(self.balao.saida, "Salvar imagem")  # fecha o aviso
            clicar(self.balao.saida, "Salvar imagem")

    def test_erro_ao_salvar(self):
        mapa, _ = self.abrir()
        area = self.balao.por(Gtk.Box())
        with mock.patch("desenho_mapa.png", return_value=b"x"):
            self.balao.salvar_imagem(
                janela_mapa.Andamento(mapa), str(self.pasta / "nao_existe" / "a.png"), True, area
            )
            alvo = self.pasta / "a.png"
            alvo.write_bytes(b"antes")
            with mock.patch("os.replace", side_effect=OSError(28, "cheio")):
                self.balao.salvar_imagem(janela_mapa.Andamento(mapa), str(alvo), True, area)
        self.assertIn("Não consegui salvar", textos(area))
        self.assertEqual(alvo.read_bytes(), b"antes")
        self.assertEqual(os.listdir(self.pasta), ["a.png"])

    # ---- O que já foi visto ----

    def com_progresso(self):
        """Troca a conta por uma simples: tudo falta, menos a rede e o que foi marcado."""

        def calcular(respostas, mapa, marcados=()):
            self.respostas = respostas
            return {
                no.endereco: [
                    progresso.Passo(chave, True, "marcado por você")
                    if (no.endereco, chave) in marcados
                    else progresso.Passo(
                        chave, chave == "rede", "", "" if chave == "rede" else f"nmap -x{chave} {no.endereco}"
                    )
                    for chave in progresso.NOMES
                ]
                for no in mapa.nos
            }

        def resumo(passos):
            return [
                progresso.Falta(f"Ver {nome} em 7 máquinas", f"nmap -y{nome} 192.168.56.0/24", nome, [LINUX])
                for nome in ("a versão", "todas as portas")
            ]

        for nome, falsa in (("calcular", calcular), ("resumo", resumo)):
            troca = mock.patch.object(progresso, nome, falsa)
            troca.start()
            self.addCleanup(troca.stop)

    def test_proximo_passo(self):
        self.com_progresso()
        self.abrir()
        achados = textos(self.balao.saida)
        for esperado in ("Próximo passo", "Ver a versão em 7 máquinas.", "nmap -ya versão 192.168.56.0/24"):
            self.assertIn(esperado, achados)
        self.assertIn("Para juntar vários scans, comece uma investigação.", achados)
        self.assertNotIn("Ver todas as portas em 7 máquinas.", achados)
        clicar(self.balao.saida, "O que mais falta")
        self.assertIn("Ver todas as portas em 7 máquinas.", textos(self.balao.saida))

    def test_marcar_e_desfazer(self):
        self.com_progresso()
        self.abrir()
        clicar(self.balao.saida, "Ver em lista")
        clicar(self.balao.saida, LINUX)
        self.assertIn("Visto: 1 de 5", textos(self.balao.saida))
        self.assertIn(f"nmap -xudp {LINUX}", textos(self.balao.saida))
        clicar(self.balao.saida, "Marcar como visto: Portas UDP")
        self.assertIn("Visto: 2 de 5", textos(self.balao.saida))
        self.assertNotIn(f"nmap -xudp {LINUX}", textos(self.balao.saida))
        self.abrir()  # outra resposta: a marca continua
        self.assertEqual(self.balao._marcados, {(LINUX, "udp")})
        clicar(self.balao.saida, "Ver em lista")
        clicar(self.balao.saida, LINUX)
        clicar(self.balao.saida, "Desfazer: Portas UDP")
        self.assertIn("Visto: 1 de 5", textos(self.balao.saida))
        self.assertEqual(self.balao._marcados, set())

    def test_olhar_cada_servico(self):
        self.com_progresso()
        passos = [
            progresso.Passo("SSH", True),
            progresso.Passo("SMB", comando=f"smbclient -N -L {LINUX}"),
            progresso.Passo("Site", detalhe="srv-joao"),
        ]
        with mock.patch.object(progresso, "servicos_para_olhar", return_value=passos):
            janela = self.grande()
            for onde in (self.balao.saida, janela):
                clicar(onde, "Ver em lista")
                clicar(onde, LINUX)
                clicar(onde, "Olhar cada serviço: 1 de 3")
                self.assertIn(f"smbclient -N -L {LINUX}", textos(onde))
                self.assertEqual(textos(onde).count("Marcar como visto"), 4)  # só nos cinco passos
            janela.b_esconder.set_active(True)
            clicar(janela, "Olhar cada serviço: 1 de 3")
            self.assertFalse(any("smbclient" in t or "joao" in t for t in textos(janela)))
        with mock.patch.object(progresso, "servicos_para_olhar", side_effect=ValueError):
            self.abrir()
            clicar(self.balao.saida, "Ver em lista")
            clicar(self.balao.saida, LINUX)
            self.assertNotIn("Olhar cada serviço", textos(self.balao.saida))

    def test_usa_a_investigacao(self):
        self.com_progresso()
        r = base.explicar(SETE, base.LAB)
        mapa = mapa_rede.montar(r, base.LAB)
        inv = mock.Mock(nome="x", itens=[mock.Mock(r="antigo"), mock.Mock(r=None), mock.Mock(r=r)])
        inv.marcados = {(LINUX, "udp")}
        self.balao.investigacao = inv
        andamento = self.balao._andamento(mapa, r)
        self.balao.investigacao = None
        self.assertEqual(self.respostas, ["antigo", r])
        self.assertIs(andamento.marcados, inv.marcados)
        self.assertEqual(andamento.vistos[LINUX], 2)

    def test_janela_mostra_o_que_falta(self):
        self.com_progresso()
        janela = self.grande()
        self.assertIn("Falta ver: a versão em 7 máquinas e todas as portas em 7 máquinas.", textos(janela))
        self.assertLessEqual(janela.get_preferred_size()[0].height, 580)
        clicar(janela, "Ver os comandos")
        self.assertIn("nmap -ya versão 192.168.56.0/24", textos(janela))
        janela.b_esconder.set_active(True)
        for abrir in (None, lambda: (clicar(janela, "Ver em lista"), clicar(janela, "Máquina 2"))):
            if abrir:
                abrir()
            esperar()
            self.assertIn(janela_mapa.SEM_COMANDOS, textos(janela))
            self.assertFalse(any("nmap" in t or "192.168" in t for t in textos(janela)))

    def test_defeito_na_conta_nao_esconde_o_mapa(self):
        with mock.patch.object(progresso, "calcular", side_effect=ValueError):
            self.abrir()
        achados = textos(self.balao.saida)
        self.assertIn("Ver grande", achados)
        self.assertNotIn("Próximo passo", achados)
        self.assertNotIn(janela_mapa.ANEL, achados)

    def test_marcas_nao_passam_para_outra_rede(self):
        def responder(texto):
            r = base.explicar(texto, base.LAB)
            r["mapa"] = mapa_rede.montar(r, base.LAB)
            self.balao.conferir_marcas(r)
            return self.balao._andamento(r["mapa"], r) if r["mapa"] else None

        responder(SETE).marcar(LINUX, "udp")
        responder(base.META)  # só uma máquina, da mesma rede
        self.assertEqual(responder(SETE).marcados, {(LINUX, "udp")})
        antigo = responder(SETE)
        responder("nmap 10.9.9.9")  # um comando não tem resultado
        self.balao.investigacao = inv = Investigacao("x")
        self.addCleanup(setattr, self.balao, "investigacao", None)
        inv.marcados.add((NADA, "todas"))
        responder(SETE)
        self.assertEqual(inv.marcados, {(LINUX, "udp"), (NADA, "todas")})
        self.assertIs(antigo.marcados, inv.marcados)
        self.balao.investigacao = None
        responder(SETE).marcar(LINUX, "udp")
        responder(base.META.replace("192.168.56", "10.1.1"))
        self.assertEqual(responder(SETE).marcados, set())

    def test_janela_fechada_sai_da_memoria(self):
        mapa, r = self.abrir()
        andamento, vivas = self.balao._andamento(mapa, r), []
        for _ in range(5):
            self.balao._ver_grande(andamento, r)
            janela = self.balao.janela_mapa
            clicar(janela, "Ver em lista")
            clicar(janela, LINUX)
            janela.b_esconder.set_active(True)
            janela.abrir_comandos()
            vivas.append(weakref.ref(janela))
            janela.destroy()
            del janela
            esperar()
        gc.collect()
        esperar()
        gc.collect()
        self.assertEqual([v for v in vivas if v()], [])

    def test_tema_redesenha_o_mapa(self):
        self.abrir()
        self.balao.show()
        desenho = pecas(self.balao.saida, janela_mapa.DesenhoDoMapa)[0]
        fim = time.monotonic() + 0.5
        while time.monotonic() < fim:  # termina de abrir, para só o tema pedir outro desenho
            esperar()
        self.assertTrue(desenho.areas)
        with mock.patch("desenho_mapa.desenhar", return_value=[]) as desenhar:
            config.gravar_cfg(tema="escuro")
            estilo.aplicar_tema()
            self.addCleanup(estilo.aplicar_tema, "claro")
            fim = time.monotonic() + 2
            while not desenhar.called and time.monotonic() < fim:
                esperar()
        self.assertIs(desenhar.call_args.args[4], estilo.TEMAS["escuro"])


@unittest.skipUnless(TEM_TELA, "sem interface gráfica")
class BalaoEJanela(unittest.TestCase):
    """O balão e a janela grande com o ícone de verdade: o balão não pode mostrar IPs por cima dela."""

    def setUp(self):
        pasta = tempfile.TemporaryDirectory()
        self.addCleanup(pasta.cleanup)
        for troca in (
            mock.patch.object(config, "CFG", Path(pasta.name) / "config.json"),
            mock.patch("atualizacao.procurar", return_value=None),
        ):
            troca.start()
            self.addCleanup(troca.stop)
        self.icone = Icone(mock.Mock())
        self.balao = self.icone.popup
        self.addCleanup(self.icone.destroy)
        self.addCleanup(self.balao.destroy)
        self.addCleanup(self.fechar)
        r = base.explicar(SETE, base.LAB)
        r["mapa"] = mapa_rede.montar(r, base.LAB)
        self.balao.mostrar(SETE, r)
        self.balao.mostrar_campo(False)
        self.icone.abrir()
        clicar(self.balao, "Mapa: 7")
        clicar(self.balao, "Ver grande")
        self.janela = self.balao.janela_mapa

    def fechar(self):
        self.balao._voltar = False
        if self.balao.janela_mapa:
            self.balao.janela_mapa.destroy()

    def test_balao_da_lugar_e_volta_na_mesma_aba(self):
        self.assertFalse(self.balao.get_visible())
        self.janela.destroy()
        esperar()
        self.assertTrue(self.balao.get_visible())
        self.assertIn("Ver grande", textos(self.balao))

    def test_balao_fechado_pela_pessoa_nao_volta(self):
        self.icone.abrir()
        self.balao.hide()
        self.janela.destroy()
        self.assertFalse(self.balao.get_visible())

    def test_nada_aparece_por_cima(self):
        for ligar in (
            lambda sim: self.janela.b_esconder.set_active(sim),
            lambda sim: self.janela.apresentar(sim),
        ):
            self.icone.abrir()  # sem esconder nada, a pessoa pode abrir o balão
            self.assertTrue(self.balao.get_visible())
            ligar(True)
            self.assertFalse(self.balao.get_visible())
            antes = self.icone.explicado
            self.icone.explicar("nmap 10.9.9.9")
            self.icone.explicar("")
            self.icone.abrir()
            esperar()
            self.assertFalse(self.balao.get_visible())
            self.assertFalse(self.icone.pode_acompanhar())
            self.assertEqual(self.icone.explicado, antes)
            self.assertEqual(len(self.janela.mapa.nos), 7)
            self.assertIsNone(self.icone.get_tooltip_text())
            ligar(False)

    def test_sair_com_relatorio_aberto_pergunta(self):
        self.janela.b_esconder.set_active(True)
        self.balao.investigacao = inv = Investigacao("x")
        inv.itens, inv.salvo = [mock.Mock()], False
        self.icone.pedir_saida()
        self.assertTrue(self.balao.get_visible())
        self.assertIn("O relatório ainda não foi salvo", textos(self.balao))
        self.balao.investigacao = None


if __name__ == "__main__":
    unittest.main()
