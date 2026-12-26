"""O que o teste de uso da 0.24 encontrou: avisos que faltavam e informações erradas."""

import time
import unittest
from unittest import mock

import base  # prepara o caminho do código, por isso vem antes

# isort: split
import falhas
import investigacao
import progresso
import relatorio_arquivo as arq
from test_progresso import REDE, A, maquina, par, scan
from test_relatorio_arquivo import com

try:
    import gi

    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gdk, Gtk

    from balao import Balao

    TEM_TELA = Gdk.Display.get_default() is not None
except (ImportError, ValueError):  # Python sem GTK
    TEM_TELA = False

TODAS = {"escondidas": "65534 closed tcp ports (reset)"}


def cobertura(texto):
    """O aviso de portas que faltam, ou None."""
    r = base.explicar(texto, base.LAB)
    progresso.avisar_cobertura(r)
    return next((b for b in r["blocos"] if b["titulo"] == "Faltam portas"), None)


class FaltamPortas(unittest.TestCase):
    """Um scan comum não olha todas as portas, e a pessoa precisa saber."""

    def test_scan_comum_diz_quantas_e_mostra_o_comando(self):
        for comando, quantas in (("nmap", "1.000"), ("nmap -sV", "1.000"), ("nmap -F", "100")):
            with self.subTest(comando):
                b = cobertura(scan(f"{comando} {A}", maquina(A)))
                self.assertIn(f"só as {quantas} portas", b["texto"])
                self.assertEqual(b["comando"], f"nmap -p- {A}")

    def test_varias_maquinas_ou_internet_sem_comando(self):
        for texto in (par(f"nmap {REDE}"), scan("nmap 8.8.8.8", maquina("8.8.8.8"))):
            self.assertEqual(cobertura(texto)["comando"], "")

    def test_nao_avisa_sem_certeza(self):
        for texto in (
            scan(f"nmap -p- {A}", maquina(A, **TODAS)),
            scan(f"nmap -p 22 {A}", maquina(A, escondidas="")),
            f"$ nmap {A}",
            maquina(A),
            scan(f"nmap -sn {A}", f"Nmap scan report for {A}\nHost is up (0.01s latency).\n"),
        ):
            with self.subTest(texto[:30]):
                self.assertIsNone(cobertura(texto))


class FalhasNaoConsultadas(unittest.TestCase):
    """O relatório avisa quando a gravidade ainda pode subir."""

    def setUp(self):
        site = "80/tcp open http Apache httpd 2.4.49 ((Unix))\n22/tcp open ssh OpenSSH 7.4 (protocol 2.0)"
        self.inv = com(scan(f"nmap -sV {A}", maquina(A, linhas=site)))

    def resumo(self):
        return arq.montar(self.inv, ".md").decode().split("## 2.")[0]

    def test_conta_cada_programa_uma_vez(self):
        with mock.patch.dict(falhas._memoria, clear=True):
            nomes = [v["nome"] for v in investigacao.sem_consulta(self.inv)]
            self.assertEqual(sorted(nomes), ["Apache", "OpenSSH"])
            self.assertIn("As falhas conhecidas de 2 programas não foram consultadas", self.resumo())

    def test_some_depois_da_consulta(self):
        with mock.patch("falhas.ja_consultadas", return_value=[]):
            self.assertEqual(investigacao.sem_consulta(self.inv), [])
            self.assertNotIn("não foram consultadas", self.resumo())


class EnderecoDaRede(unittest.TestCase):
    """192.168.56.0, de 192.168.56.0/24, não é uma máquina."""

    def test_nao_entra_como_alvo(self):
        alvos = arq._alvos(com(par(f"nmap -sn {REDE}", linhas="", escondidas=""), par(f"nmap {REDE}")))
        self.assertEqual(sorted(alvos), ["192.168.56.101", "192.168.56.102"])


@unittest.skipUnless(TEM_TELA, "precisa de tela e do GTK")
class Tela(unittest.TestCase):
    """Antes de salvar, a pessoa pode consultar tudo de uma vez."""

    def setUp(self):
        self.b = Balao(mock.Mock(**{"altura_livre.return_value": 800}))
        self.addCleanup(self.b.destroy)
        site = "80/tcp open http Apache httpd 2.4.49 ((Unix))\n22/tcp open ssh OpenSSH 7.4 (protocol 2.0)"
        self.b.investigacao = com(scan(f"nmap -sV {A}", maquina(A, linhas=site)))
        limpa = mock.patch.dict(falhas._memoria, clear=True)
        limpa.start()
        self.addCleanup(limpa.stop)

    def pecas(self, tipo, w=None):
        w = w or self.b
        filhos = w.get_children() if isinstance(w, Gtk.Container) else []
        return [w] * isinstance(w, tipo) + [x for f in filhos for x in self.pecas(tipo, f)]

    def textos(self):
        return "\n".join(x.get_text() for x in self.pecas(Gtk.Label))

    def consultar(self, falsa):
        """Clica em Consultar agora e espera terminar."""
        with mock.patch("falhas.consultar", side_effect=falsa) as chamada:
            self.b.escolher_formato()
            self.assertIn("Falhas não consultadas em 2 programas", self.textos())
            next(x for x in self.pecas(Gtk.Button) if x.get_label() == "Consultar agora").clicked()
            vez, limite = self.b.vez, time.monotonic() + 5
            while self.b.vez == vez and time.monotonic() < limite:
                Gtk.main_iteration_do(False)
        return chamada

    def test_consulta_todos_e_o_aviso_some(self):
        def falsa(cpe, versao):
            for produto in cpe.split("|"):
                falhas._memoria[produto, versao] = []

        self.assertEqual(self.consultar(falsa).call_count, 2)
        self.assertNotIn("não consultadas", self.textos())
        self.assertIn("Consulta terminada", self.textos())

    def test_sem_internet_avisa_e_deixa_salvar(self):
        self.consultar(falhas.FalhaConsulta("Não consegui falar com o NVD."))
        self.assertIn("Nem tudo foi consultado", self.textos())
        self.assertIn("Escolher onde salvar", self.textos())


if __name__ == "__main__":
    unittest.main()
