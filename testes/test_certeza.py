"""Certeza dos achados (0.25): nada vira confirmado sem aparecer no resultado ou sem a pessoa dizer."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

# isort: split
import certeza
import config
import falhas
import investigacao
import relatorio_arquivo as arq
import reteste
from comum import BASE
from test_progresso import A, maquina, scan
from test_relatorio_arquivo import FALHA, com

try:
    import gi

    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gdk, Gtk

    from balao import Balao

    TEM_TELA = Gdk.Display.get_default() is not None
except (ImportError, ValueError):  # Python sem GTK
    TEM_TELA = False

LINHAS = """21/tcp open ftp vsftpd 3.0.3
| ftp-anon: Anonymous FTP login allowed (FTP code 230)
80/tcp open http Apache httpd 2.4.49 ((Unix))"""
DEBIAN = "22/tcp open ssh OpenSSH 9.6p1 Debian 3 (protocol 2.0)"
B = "192.168.56.102"


def v(nome="Apache", versao="2.4.49", distro=False):
    """Um programa, como nmap.achar_versoes devolve."""
    return {"nome": nome, "versao": versao, "cpe": "a:b", "distro": distro}


class Regras(unittest.TestCase):
    """O nível, o que já se sabe e como confirmar."""

    def test_versao_nunca_e_confirmada(self):
        casos = (
            (v(), certeza.PROVAVEL, "httpd -v"),
            (v("OpenSSH", "9.6p1", True), certeza.PISTA, "dpkg -l openssh-server"),
            (v("PHP", "8.1.2", True), certeza.PISTA, "dpkg -l 'php*'"),
            (v("Tomcat", "9"), certeza.PISTA, ""),
        )
        for programa, nivel, comando in casos:
            with self.subTest(programa["nome"]):
                c = certeza.da_versao(programa, [])
                self.assertEqual((c.nivel, c.comando), (nivel, comando))
                self.assertIn((False, "Ninguém conferiu no servidor"), c.sabe)
                self.assertTrue(c.confirmar)

    def test_pacote_de_red_hat(self):
        c = certeza.da_versao(v(distro=True), ["80/tcp open http Apache httpd 2.4.49 (CentOS)"])
        self.assertEqual(c.comando, "rpm -q httpd")

    def test_todo_programa_tem_como_confirmar(self):
        for p in BASE["produtos"]:
            dados = certeza.CONFERIR[p["nome"]]
            self.assertTrue(dados.get("comando") or dados.get("texto"), p["nome"])

    def test_alerta(self):
        for titulo, prova, nivel in (
            ("FTP aberto sem senha", ["Anonymous FTP login allowed"], certeza.CONFIRMADO),
            ("Pode ser um proxy aberto", ["x"], certeza.PISTA),
            ("Senha ou chave em comentário", ["x"], certeza.PROVAVEL),
            ("Pasta exposta", ["Potentially OPEN"], certeza.PROVAVEL),
        ):
            with self.subTest(titulo):
                self.assertEqual(certeza.do_alerta(titulo, prova).nivel, nivel)


class ComInvestigacao(unittest.TestCase):
    """Uma investigação com um achado de cada certeza."""

    def setUp(self):
        memoria = mock.patch.dict(falhas._memoria, clear=True)
        memoria.start()
        self.addCleanup(memoria.stop)
        duas = maquina(A, linhas=LINHAS), maquina(B, linhas=DEBIAN)
        self.inv = com(scan(f"nmap -sV -sC {A} {B}", *duas))
        versoes = {x["nome"]: x for x in investigacao.sem_consulta(self.inv)}
        for nome in ("Apache", "OpenSSH"):
            for produto in versoes[nome]["cpe"].split("|"):
                falhas._memoria[produto, versoes[nome]["versao"]] = [FALHA]

    def achar(self, trecho):
        return next(a for a in investigacao.todos(self.inv) if trecho in a.titulo)

    def resumo(self):
        return arq.montar(self.inv, ".md").decode().split("## 2.")[0]


class Relatorio(ComInvestigacao):
    """O que o relatório diz de cada um."""

    def test_niveis_e_ordem(self):
        niveis = {n: self.achar(n).certeza.nivel for n in ("FTP", "Apache", "OpenSSH", "vsftpd")}
        self.assertEqual(
            niveis,
            {
                "FTP": certeza.CONFIRMADO,
                "Apache": certeza.PROVAVEL,
                "OpenSSH": certeza.PISTA,
                "vsftpd": certeza.A_CONSULTAR,
            },
        )
        titulos = [a.titulo.split(" ")[0] for a in investigacao.achados(self.inv)]
        self.assertLess(titulos.index("Apache"), titulos.index("OpenSSH"))  # as duas são críticas

    def test_so_o_confirmado_pede_acao_imediata(self):
        resumo = self.resumo()
        self.assertIn("Um pede ação imediata, por ter severidade crítica ou alta: FTP aberto", resumo)
        self.assertIn("2 podem ser graves, mas precisam de conferência no servidor: Apache", resumo)
        self.assertIn("Confira antes. Atualize o OpenSSH", resumo)
        self.assertNotIn("Confira antes. Atualize o Apache", resumo)

    def test_todos_os_formatos(self):
        for formato in (".md", ".html"):
            texto = arq.montar(self.inv, formato).decode()
            for trecho in ("Provável", "Pista", "O que cada certeza quer dizer", "httpd -v"):
                self.assertIn(trecho, texto, formato)

    def test_a_pessoa_confirma_e_desfaz(self):
        self.inv.salvo = True
        self.inv.decidir(self.achar("Apache"), certeza.MARCOU)
        a = self.achar("Apache")
        self.assertEqual((a.certeza.nivel, a.certeza.confirmar), (certeza.CONFIRMADO, ""))
        self.assertFalse(self.inv.salvo)
        self.assertIn("2 pedem ação imediata", self.resumo())
        self.inv.decidir(a, "")
        self.assertEqual(self.achar("Apache").certeza.nivel, certeza.PROVAVEL)

    def test_nao_se_aplica_sai_da_conta_mas_o_relatorio_conta(self):
        antes = len(investigacao.achados(self.inv))
        self.inv.decidir(self.achar("OpenSSH"), certeza.DESCARTOU)
        self.assertEqual(len(investigacao.achados(self.inv)), antes - 1)
        texto = arq.montar(self.inv, ".md").decode()
        self.assertIn("### Não se aplica", texto)
        self.assertNotIn("OpenSSH 9.6p1 com falhas", self.resumo())

    def test_descartar_nao_vira_corrigido_no_reteste(self):
        ponto = reteste.Ponto(B, "OpenSSH 9.6p1 com falhas conhecidas", 0, "22/tcp", "nmap")
        self.inv.anterior = mock.Mock(pontos=[ponto])
        self.inv.decidir(self.achar("OpenSSH"), certeza.DESCARTOU)
        self.assertEqual([s for _, s in reteste.conferir(self.inv)], [reteste.DESCARTADO])
        self.assertEqual(reteste.frase(self.inv), "1 não se aplica")


class AchadosPeloTeste(unittest.TestCase):
    """Defeitos que o teste da 0.25 encontrou antes de publicar."""

    def setUp(self):
        memoria = mock.patch.dict(falhas._memoria, clear=True)
        memoria.start()
        self.addCleanup(memoria.stop)

    def achados(self, *textos):
        """Os achados destes resultados, com as falhas de todas as versões já consultadas."""
        inv = com(*textos)
        for item in inv.itens:
            for _, _, x in investigacao._versoes(item):
                for produto in x["cpe"].split("|"):
                    falhas._memoria[produto, x["versao"]] = [FALHA]
        self.inv = inv
        return {(a.maquina, a.titulo.split(" com ")[0]): a for a in investigacao.achados(inv)}

    def test_script_com_erro_nao_e_achado(self):
        erro = "80/tcp open http\n|_http-git: ERROR: Script execution failed (use -d to debug)"
        self.assertEqual(self.achados(scan(f"nmap -sC {A}", maquina(A, linhas=erro))), {})

    def test_falha_apontada_pelo_nmap_entra(self):
        smb = """445/tcp open microsoft-ds
| smb-vuln-ms17-010:
|   VULNERABLE:
|   Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)
|     State: VULNERABLE
|_    Risk factor: HIGH"""
        (a,) = self.achados(scan(f"nmap -sC {A}", maquina(A, linhas=smb))).values()
        self.assertEqual((a.nivel, a.certeza.nivel), (investigacao.ALTA, certeza.PROVAVEL))
        self.assertIn("ms17-010", a.titulo)
        nao = smb.replace("State: VULNERABLE", "State: NOT VULNERABLE")
        self.assertEqual(self.achados(scan(f"nmap -sC {A}", maquina(A, linhas=nao))), {})

    def test_a_distribuicao_vale_para_a_maquina_toda(self):
        linhas = "22/tcp open ssh OpenSSH 7.4 (protocol 2.0)\n80/tcp open http Apache httpd 2.4.6 ((CentOS))"
        ssh = self.achados(scan(f"nmap -sV {A}", maquina(A, linhas=linhas)))[A, "OpenSSH 7.4"]
        self.assertEqual((ssh.certeza.nivel, ssh.certeza.comando), (certeza.PISTA, "rpm -q openssh-server"))

    def test_outras_distribuicoes(self):
        for nome in ("Rocky Linux", "AlmaLinux", "Amazon Linux", "Linux/SUSE", "openSUSE", "centos"):
            with self.subTest(nome):
                linha = f"80/tcp open http Apache httpd 2.4.37 (({nome}))"
                (a,) = self.achados(scan(f"nmap -sV {A}", maquina(A, linhas=linha))).values()
                self.assertEqual((a.certeza.nivel, a.certeza.comando), (certeza.PISTA, "rpm -q httpd"))

    def test_a_prova_e_da_propria_maquina(self):
        a, b = (f"80/tcp open http Apache httpd 2.4.37 (({x}))" for x in ("centos", "Ubuntu"))
        texto = scan("nmap -sV 192.168.56.0/24", maquina(A, linhas=a), maquina(B, linhas=b))
        achados = self.achados(texto)
        self.assertEqual(achados[A, "Apache 2.4.37"].prova, [a])
        self.assertEqual(achados[B, "Apache 2.4.37"].prova, [b])
        self.assertEqual(achados[B, "Apache 2.4.37"].certeza.comando, "dpkg -l apache2")

    def test_duas_portas_no_mesmo_achado(self):
        linhas = "80/tcp open http Apache httpd 2.4.49\n8080/tcp open http Apache httpd 2.4.49"
        (a,) = self.achados(scan(f"nmap -sV {A}", maquina(A, linhas=linhas))).values()
        self.assertEqual(arq._ativo(a), f"{A}, portas 80/tcp, 8080/tcp")

    def test_resultado_mais_pobre_nao_melhora_a_certeza(self):
        nmap = scan(f"nmap -sV {A}", maquina(A, linhas="80/tcp open http Apache httpd 2.4.41 ((Ubuntu))"))
        curl = f"$ curl -sI http://{A}\nHTTP/1.1 200 OK\nServer: Apache/2.4.41"
        a = self.achados(nmap, curl)[A, "Apache 2.4.41"]
        self.assertEqual((a.certeza.nivel, a.porta), (certeza.PISTA, "80/tcp"))

    def test_versao_trocada_sai_da_lista(self):
        antes, depois = (
            scan(f"nmap -sV {A}", maquina(A, linhas=f"80/tcp open http Apache httpd 2.4.{n}"))
            for n in (49, 62)
        )
        self.assertEqual(list(self.achados(antes, depois)), [(A, "Apache 2.4.62")])

    def test_a_capa_diz_quantas_maquinas_ficaram_de_fora(self):
        self.achados(scan("nmap 192.168.56.0/24", *(maquina(f"192.168.56.{n}") for n in range(1, 8))))
        inicio = arq.montar(self.inv, ".md").decode().split("## 2.")[0]
        self.assertEqual(inicio.count("192.168.56.4 e mais 3"), 2)  # na tabela da capa e no resumo

    def test_decisoes_voltam_no_reteste(self):
        texto = scan(f"nmap -sV {A} {B}", maquina(A, linhas=LINHAS), maquina(B, linhas=DEBIAN))
        achados = self.achados(texto)
        self.inv.decidir(achados[B, "OpenSSH 9.6p1"], certeza.DESCARTOU)
        self.inv.decidir(achados[A, "Apache 2.4.49"], certeza.MARCOU)
        with tempfile.TemporaryDirectory() as pasta:
            caminho = arq.salvar(self.inv, f"{pasta}/r.md", ".md")
            nova = reteste.comecar(reteste.ler(caminho))
        self.assertEqual(nova.decisoes, self.inv.decisoes)

    def test_descartar_tudo_nao_diz_que_nada_apareceu(self):
        linha = "80/tcp open http Apache httpd 2.4.49"
        (a,) = self.achados(scan(f"nmap -sV {A}", maquina(A, linhas=linha))).values()
        self.inv.decidir(a, certeza.DESCARTOU)
        texto = arq.montar(self.inv, ".md").decode()
        self.assertNotIn("Nada chamou a atenção", texto)
        self.assertIn("marcado como não se aplica", texto)


@unittest.skipUnless(TEM_TELA, "precisa de tela e do GTK")
class Tela(ComInvestigacao):
    """A lista e a tela de um achado."""

    def setUp(self):
        super().setUp()
        troca = mock.patch.object(config, "CFG", Path(__file__).parent / "nao-existe.json")
        troca.start()
        self.addCleanup(troca.stop)
        self.b = Balao(mock.Mock(**{"altura_livre.return_value": 800}))
        self.addCleanup(self.b.destroy)
        self.b.investigacao = self.inv

    def pecas(self, tipo, w=None):
        w = w or self.b
        filhos = w.get_children() if isinstance(w, Gtk.Container) else []
        return [w] * isinstance(w, tipo) + [x for f in filhos for x in self.pecas(tipo, f)]

    def textos(self):
        return "\n".join(x.get_text() for x in self.pecas(Gtk.Label))

    def clicar(self, comeco):
        nomes = [(x.get_accessible().get_name() or x.get_label() or "", x) for x in self.pecas(Gtk.Button)]
        next(x for nome, x in nomes if nome.startswith(comeco)).clicked()

    def test_do_comeco_ao_fim(self):
        self.b.ver_investigacao()
        self.clicar("Ver 4 achados")
        self.assertIn("4 achados", self.textos())
        self.clicar("Apache 2.4.49")
        self.assertIn("Provável", self.textos())
        self.assertIn("httpd -v", self.textos())
        self.clicar("Já confirmei")
        self.assertIn("Confirmado por você", self.textos())
        self.assertNotIn("httpd -v", self.textos())
        self.clicar("Desfazer")
        self.clicar("Não se aplica")
        self.clicar("Voltar para Achados")
        self.assertIn("3 achados", self.textos())

    def test_confirmado_so_pode_ser_descartado(self):
        self.b.ver_achados()
        self.clicar("FTP aberto")
        self.assertNotIn("Já confirmei", self.textos())
        self.assertIn("Não se aplica", self.textos())

    def test_achado_que_mudou_volta_para_a_lista(self):
        self.b._ver_achado(A, "não existe mais")
        self.assertIn("4 achados", self.textos())


if __name__ == "__main__":
    unittest.main()
