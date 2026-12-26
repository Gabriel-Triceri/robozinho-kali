"""Investigação e relatório (0.15): o que entra, a prioridade, as provas e a segurança do arquivo."""

import os
import re
import tempfile
import unittest
from html.parser import HTMLParser
from unittest import mock

import base  # noqa: F401  (prepara o caminho do código)
import certeza
import falhas
import investigacao as i
import relatorio_arquivo as arq
from base import META, ver
from test_scripts_e_programas import REAL

SEGUNDA = "Nmap scan report for 192.168.56.102\nHost is up.\nPORT   STATE SERVICE\n22/tcp open  ssh"
FALHA = {
    "id": "CVE-2021-0001",
    "nota": 9.8,
    "gravidade": "crítica",
    "ataques": True,
    "exploit": True,
    "resumo": "Resumo.",
    "condicao": None,
    "original": "",
    "correcao": "2.3.5 ou mais nova",
    "epss": 0.9,
    "contestada": False,
}
FICHA = {
    "registro": {"criado": "2016-03-08", "vence": "2030-03-08", "titular": None, "dnssec": False},
    "dns": {"existe": True, "ips": {}, "mx": [""], "spf": "v=spf1 -all", "dmarc": None},
    "nomes": "falhou",
    "donos": {},
}


def com(*textos, **dados):
    """Investigação que já recebeu estes textos."""
    inv = i.Investigacao(dados.pop("nome", "Aula 5"), **dados)
    for texto in textos:
        inv.acrescentar(texto, ver(texto)[0], [])
    return inv


TEXTOS = (".html", ".md")
try:
    import relatorio_pdf  # noqa: F401
except (ImportError, ValueError):
    TEM_PDF = False
else:
    TEM_PDF = True


class Itens(unittest.TestCase):
    """O que entra na investigação."""

    def test_so_resultado_entra(self):
        for texto in ("nmap -sV 192.168.56.101", "o que é filtered", "xyzzy", "example.com", "-sS"):
            self.assertEqual(com(texto).itens, [], texto)
        self.assertEqual(len(com(META, SEGUNDA).itens), 2)

    def test_repetido_nao_duplica(self):
        self.assertEqual(len(com(META, META).itens), 1)

    def test_salvo_nota_e_tirar(self):
        inv = com(META)
        self.assertFalse(inv.salvo)
        inv.salvo = True
        inv.anotar(inv.itens[0], "")
        self.assertTrue(inv.salvo)
        inv.anotar(inv.itens[0], " x ")
        self.assertFalse(inv.salvo)
        inv.tirar(inv.itens[0])
        self.assertEqual(inv.itens, [])

    def test_ficha_atualiza_a_mesma(self):
        inv = com()
        self.assertIs(
            inv.acrescentar_ficha("example.com", FICHA),
            inv.acrescentar_ficha("example.com", {**FICHA, "nomes": {"nomes": [], "fonte": "x"}}),
        )
        self.assertEqual(len(inv.itens), 1)
        self.assertIsInstance(inv.itens[0].ficha["nomes"], dict)


class Conclusoes(unittest.TestCase):
    """Prioridade, prova, certeza, máquinas e etapas."""

    def setUp(self):
        p = mock.patch.dict(falhas._memoria, clear=True)
        p.start()
        self.addCleanup(p.stop)

    def achar(self, inv, trecho):
        return next(a for a in i.achados(inv) if trecho in a.titulo)

    def test_alerta_sem_senha_vem_primeiro_e_tem_prova(self):
        inv = com("nmap -sC 192.168.56.101\n" + REAL)
        ftp = self.achar(inv, "FTP aberto sem senha")
        self.assertEqual((ftp.nivel, ftp.porta, ftp.codigos), (i.ALTA, "21/tcp", ["CWE-306"]))
        self.assertIn("Anonymous FTP login allowed", ftp.prova[0])
        self.assertEqual(self.achar(inv, "Pasta .git").codigos, ["CWE-527"])
        self.assertEqual(self.achar(inv, "SMB 1").nivel, i.MEDIA)
        self.assertTrue(ftp.recomendacao.startswith("Desligue o acesso anônimo"))
        self.assertNotIn("Como corrigir", ftp.descricao + ftp.risco)
        niveis = [a.nivel for a in i.achados(inv)]
        self.assertEqual(niveis, sorted(niveis))

    def test_versao_nao_consultada_aparece_como_pendente(self):
        a = self.achar(com(META), "vsftpd 2.3.4")
        self.assertEqual((a.nivel, a.certeza.nivel), (i.INFORMATIVA, certeza.A_CONSULTAR))
        self.assertIn("não consultadas", a.titulo)

    def test_falha_usada_em_ataques_vem_primeiro(self):
        falhas._memoria["vsftpd_project:vsftpd", "2.3.4"] = [FALHA]
        a = self.achar(com(META), "vsftpd 2.3.4")
        self.assertEqual((a.nivel, a.certeza.nivel, a.maquina), (i.CRITICA, certeza.PISTA, "192.168.56.101"))
        self.assertIn("CVE-2021-0001", a.descricao)
        self.assertIn("2.3.5", a.recomendacao)
        falhas._memoria["vsftpd_project:vsftpd", "2.3.4"] = [
            {**FALHA, "ataques": False, "gravidade": "baixa"}
        ]
        self.assertEqual(self.achar(com(META), "vsftpd 2.3.4").nivel, i.BAIXA)

    def test_nenhuma_falha_nao_vira_achado(self):
        falhas._memoria["vsftpd_project:vsftpd", "2.3.4"] = []
        inv = com(META)
        self.assertFalse([a for a in i.achados(inv) if "vsftpd" in a.titulo])
        self.assertEqual(i.positivos(inv), ["O NVD não lista falhas para vsftpd 2.3.4."])

    def test_maquinas_da_rede(self):
        arp = "192.168.56.1\t0a:00:27:00:00:00\t(Unknown: locally administered)\n192.168.56.7\t08:00:27:aa:bb:cc\tPCS Systemtechnik GmbH"
        inv = com(META, "sudo arp-scan -l\nInterface: eth0, type: EN10MB\n" + arp)
        rede = i.rede(inv)
        self.assertEqual(list(rede), ["192.168.56.101", "192.168.56.1", "192.168.56.7"])
        self.assertIn("VirtualBox", rede["192.168.56.101"]["fabricante"])
        self.assertIn("PCS", rede["192.168.56.7"]["fabricante"])

    def test_uma_parte_por_maquina(self):
        self.assertEqual(list(i.maquinas(com(META, SEGUNDA))), ["192.168.56.101", "192.168.56.102"])

    def test_nome_e_ip_sao_a_mesma_maquina(self):
        com_nome = SEGUNDA.replace("for 192.168.56.102", "for lab.local (192.168.56.102)")
        self.assertEqual(list(i.maquinas(com(SEGUNDA, com_nome))), ["192.168.56.102"])

    def test_scan_novo_sem_versao_nao_apaga_a_versao(self):
        simples = "Nmap scan report for 192.168.56.101\nHost is up.\nPORT STATE SERVICE\n21/tcp open ftp"
        self.assertIn("vsftpd", i.maquinas(com(META, simples))["192.168.56.101"]["21/tcp"][1])
        fechou = simples.replace("open ftp", "closed ftp")
        self.assertEqual(i.maquinas(com(META, fechou))["192.168.56.101"]["21/tcp"][0], "closed")

    def test_mapa(self):
        mapa = {m: falta for m, _, _, falta in i.mapa(com(META, SEGUNDA))}
        self.assertIn("nmap -p-", mapa["192.168.56.101"])
        self.assertIn("versão da 22/tcp", mapa["192.168.56.102"])
        completo = i.mapa(com("nmap -sV -p- 192.168.56.101\n" + META))
        self.assertEqual(completo[0][3], "")

    def test_etapas(self):
        situacoes = [s for _, s, _ in i.etapas(com("nmap 192.168.56.102\n" + SEGUNDA))]
        self.assertEqual(situacoes, ["sem domínio"] * 3 + ["feita", "feita", "falta"])
        inv = com()
        inv.acrescentar_ficha("example.com", FICHA)
        self.assertEqual([s for _, s, _ in i.etapas(inv)], ["feita", "feita", *["falta"] * 4])

    def test_ficha_traz_o_dmarc(self):
        inv = com()
        inv.acrescentar_ficha("example.com", FICHA)
        a = self.achar(inv, "Domínio sem DMARC")
        self.assertEqual(
            (a.maquina, a.nivel, a.prova), ("example.com", i.BAIXA, ["DMARC no DNS: nenhum registro"])
        )

    def test_toda_regra_de_referencia_tem_nome(self):
        for regra in i.REFERENCIAS["regras"]:
            re.compile(regra["padrao"])
            for codigo in regra["codigos"]:
                self.assertIn(codigo, i.REFERENCIAS["nomes"])


class Etiquetas(HTMLParser):
    """Junta as etiquetas e os endereços do HTML."""

    def __init__(self):
        super().__init__()
        self.nomes, self.enderecos = [], []

    def handle_starttag(self, nome, atributos):
        """Chamado pelo leitor a cada etiqueta."""
        self.nomes.append(nome)
        self.enderecos += [v for k, v in atributos if k in ("href", "src")]


class Arquivo(unittest.TestCase):
    """O texto que vai para o arquivo."""

    def test_tem_todas_as_partes(self):
        inv = com("nmap -sV 192.168.56.101\n" + REAL, alvo="192.168.56.101", autorizacao="Professor")
        inv.anotar(inv.itens[0], "Falar na aula")
        for formato in TEXTOS:
            texto = arq.montar(inv, formato).decode()
            for parte in (
                "1. Resumo executivo",
                "2. Escopo e método",
                "3. Resumo dos achados",
                "4. Achados detalhados",
                "REC-01: FTP aberto sem senha",
                "Critério de severidade",
                "Não é uma nota CVSS",
                "Anexo A",
                "Portas e serviços",
                "Resultados completos",
                "Professor",
                "Falar na aula",
                "definitions/306.html",
            ):
                self.assertIn(parte, texto, formato)

    def test_texto_do_alvo_nao_vira_codigo(self):
        mau = "<script>alert(1)</script><img src=x onerror=y> ``` \u202e[a](javascript:b)\n# Confirmado"
        scan = META.replace("vsftpd 2.3.4", 'vsftpd 2.3.4 <img src="http://x"> | [a](javascript:b) `x`')
        inv = com(scan + "\n```\n# Falso", nome=mau, alvo=mau, autorizacao=mau)
        inv.itens[0].extras.append(mau)
        inv.anotar(inv.itens[0], mau)
        pagina = arq.montar(inv, ".html").decode()
        leitor = Etiquetas()
        leitor.feed(pagina)
        self.assertFalse({"script", "img", "iframe", "svg"} & set(leitor.nomes))
        self.assertTrue(all(e.startswith("https://") for e in leitor.enderecos))
        self.assertNotIn("\u202e", pagina)
        texto = arq.montar(inv, ".md").decode()
        fora = re.sub(r"^(`{3,})\n.*?\n\1$", "", texto, flags=re.S | re.M)  # sem os trechos do terminal
        fora = fora.rpartition("<!-- reconta-dados:")[0]  # o comentário do próprio Reconta, no fim
        self.assertNotRegex(fora, r"(?<!\\)<|(?<!\\)\[a|\n# (?!Relatório)")
        self.assertNotIn("Falso", fora)

    def test_cores_do_terminal_somem(self):
        inv = com(META)
        inv.itens[0].texto += "\n[\x1b[32m200\x1b[0m]"
        for formato in TEXTOS:
            self.assertIn("200]", arq.montar(inv, formato).decode())
            self.assertNotIn("[32m", arq.montar(inv, formato).decode())

    def test_segredos_ficam_de_fora(self):
        inv = com(META, nome="password: hunter2secreta", autorizacao="senha=abcd1234")
        inv.anotar(inv.itens[0], "token=zzzz9999yyyy")
        for formato in TEXTOS:
            texto = arq.montar(inv, formato).decode()
            for segredo in ("hunter2secreta", "abcd1234", "zzzz9999yyyy"):
                self.assertNotIn(segredo, texto)

    def test_salvar(self):
        inv = com(META, nome="Aula 5: ção/../x")
        self.assertEqual(arq.nome_sugerido(inv, ".md"), "relatorio-aula-5-cao-x.md")
        with tempfile.TemporaryDirectory() as pasta:
            caminho = arq.salvar(inv, os.path.join(pasta, "a"), ".html")
            self.assertTrue(caminho.endswith("a.html"))
            self.assertEqual(os.stat(caminho).st_mode & 0o777, 0o600)
            self.assertTrue(inv.salvo)
            inv.mudou()
            with self.assertRaises(OSError):
                arq.salvar(inv, os.path.join(pasta, "nao", "existe"), ".md")
            self.assertFalse(inv.salvo)

    @unittest.skipUnless(TEM_PDF, "sem as bibliotecas gráficas")
    def test_pdf(self):
        gigante = META + "\n" + "\n".join(f"{p}/tcp open http {'x' * 300}" for p in range(1000, 1060))
        for textos in ((META, SEGUNDA), (gigante,), ()):
            inv = com(*textos, nome="Aula <b>5</b> & \u202e" + "n" * 200)
            if inv.itens:
                inv.anotar(inv.itens[0], "nota " * 100)
            conteudo = arq.montar(inv, ".pdf")
            self.assertTrue(conteudo.startswith(b"%PDF-"))
            self.assertNotIn(b"/JavaScript", conteudo)

    def test_versao_sobe_a_cada_arquivo(self):
        inv = com(META)
        with tempfile.TemporaryDirectory() as pasta:
            arq.salvar(inv, pasta + "/a", ".md")
        self.assertEqual(inv.versao, 2)

    def test_todo_resultado_dos_testes_vira_relatorio(self):
        for texto in (
            "Domain Name: EXAMPLE.COM\nCreation Date: 2016-03-08",
            "www.example.com\nvpn.example.com",
        ):
            inv = com(texto)
            self.assertEqual(len(inv.itens), 1, texto)
            for formato in TEXTOS:
                arq.montar(inv, formato)


if __name__ == "__main__":
    unittest.main()
