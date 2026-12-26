"""Testes da linha inteira do terminal, da comparação de resultados e do resumo para copiar."""

import unittest
from unittest import mock

import comparar
import falhas
import relatorio
from base import ver

ANTES = """Starting Nmap 7.94 ( https://nmap.org ) at 2026-12-20 10:00 -03
Nmap scan report for lab (192.168.56.101)
22/tcp open ssh OpenSSH 9.6p1
80/tcp open http Apache httpd 2.4.49
443/tcp closed https
3306/tcp open mysql"""
DEPOIS = """Starting Nmap 7.94 ( https://nmap.org ) at 2026-12-24 10:00 -03
Nmap scan report for lab (192.168.56.101)
22/tcp open ssh OpenSSH 9.6p1
80/tcp open http Apache httpd 2.4.72
443/tcp open https
8080/tcp open http-proxy"""


class LinhaInteira(unittest.TestCase):
    """O que vem depois da ferramenta: |, &&, > e outros programas."""

    def partes(self, linha):
        """{título: texto} das partes da linha."""
        r, _ = ver(linha)
        return r, {b["titulo"]: b["texto"] for b in r["blocos"] if b["tipo"] == "parte"}

    def test_redirecionamentos(self):
        for linha, titulo in {
            "nmap 192.168.56.101 2>/dev/null": "2> /dev/null",
            "nmap 192.168.56.101 > s.txt": "> s.txt",
            "nmap 192.168.56.101 1>s.txt": "> s.txt",
            "nmap 192.168.56.101 >> s.txt": ">> s.txt",
            "nmap 192.168.56.101 &>s.txt": "&>s.txt",
            "nmap 192.168.56.101 > s.txt 2>&1": "2>&1",
        }.items():
            with self.subTest(linha):
                r, partes = self.partes(linha)
                self.assertIn(titulo, partes)
                self.assertNotIn("erro", [b["tipo"] for b in r["blocos"]])

    def test_programas(self):
        _, partes = self.partes("nmap -oG - 192.168.56.101 | grep -iv open | sort -u")
        self.assertIn("não diferencia maiúsculas", partes["| grep -iv open"])
        self.assertIn("não têm o texto", partes["| grep -iv open"])
        self.assertIn("tira as repetidas", partes["| sort -u"])
        self.assertIn("aviso:Atenção com bash", ver("nmap 192.168.56.101 | bash")[1])
        self.assertIn("Ainda não tenho explicação para xyz", str(self.partes("dig a.com | xyz")[1]))

    def test_vale_o_nivel_mais_alto(self):
        r, t = ver("whois a.com && nmap -A 8.8.8.8")
        self.assertEqual(r["nivel"], "ativo")
        self.assertIn("Este IP é da internet", t)
        r, t = ver("whois a.com; nmap 192.168.56.300")
        self.assertIn("erro:Este IP está escrito errado", t)
        self.assertNotIn("ok:", t)

    def test_outro_programa_antes(self):
        r, t = ver("cat ips.txt | sudo nmap -sV -iL -")
        self.assertEqual((r["ferramenta"], r["nivel"]), ("nmap", "ativo"))
        self.assertIn("parte:cat ips.txt", t)
        self.assertNotIn("erro:", t)
        self.assertNotIn("Faltou o alvo", ver("subfinder -d a.com | whatweb")[1])


class Comparacao(unittest.TestCase):
    """O que mudou entre dois resultados do mesmo alvo."""

    ESPERADO = (
        "80/tcp: o programa mudou de Apache httpd 2.4.49 para Apache httpd 2.4.72.\n"
        "443/tcp: estava fechada e agora está aberta.\n"
        "3306/tcp: não aparece mais. Pode ter fechado ou não ter sido testada desta vez.\n"
        "8080/tcp: apareceu agora, aberta."
    )

    def test_mudancas_em_qualquer_ordem_de_clique(self):
        for primeiro, segundo in ((ANTES, DEPOIS), (DEPOIS, ANTES)):
            memoria = comparar.Memoria()
            self.assertIsNone(memoria.registrar(primeiro))
            self.assertEqual(memoria.registrar(segundo)["texto"], self.ESPERADO)
            self.assertEqual(memoria.registrar(segundo)["texto"], self.ESPERADO)  # clicar de novo

    def test_sem_comparacao(self):
        memoria = comparar.Memoria()
        self.assertIsNone(memoria.registrar(ANTES))
        self.assertIsNone(memoria.registrar(ANTES))
        self.assertIsNone(memoria.registrar(DEPOIS.replace(".101", ".102")))
        self.assertIsNone(memoria.registrar("80/tcp open http"))  # não dá para saber de qual máquina é

    def test_nada_mudou(self):
        memoria = comparar.Memoria()
        memoria.registrar("80/tcp open http", "192.168.56.5")
        r = memoria.registrar("80/tcp  open  http", "192.168.56.5")
        self.assertEqual(r["texto"], "Nada mudou desde o resultado anterior.")

    def test_udp_nao_diz_nada_das_tcp(self):
        memoria = comparar.Memoria()
        memoria.registrar("22/tcp open ssh\n445/tcp open x", "192.168.56.5")
        self.assertIsNone(memoria.registrar("161/udp open snmp", "192.168.56.5"))
        r = memoria.registrar("22/tcp open ssh", "192.168.56.5")  # compara com o TCP, que veio antes do UDP
        self.assertEqual(r["total"], 1)
        self.assertIn("445/tcp: não aparece mais", r["texto"])

    def test_guarda_so_os_dois_ultimos(self):
        memoria = comparar.Memoria()
        for porta in range(1, 9):
            memoria.registrar(f"{porta}/tcp open x", "192.168.56.5")
        self.assertEqual(len(memoria.maquinas["192.168.56.5", "tcp"]), 2)


class Resumo(unittest.TestCase):
    """Texto para colar no relatório."""

    def test_nmap(self):
        r, _ = ver(ANTES)
        texto = relatorio.montar(ANTES, r, ["Mudança: x."])
        for esperado in (
            "Alvo: 192.168.56.101",
            "- 80/tcp: aberta, Apache httpd 2.4.49",
            "- 443/tcp: fechada",
            "- Apache 2.4.49: ainda não consultei as falhas conhecidas.",
            "- Mudança: x.",
            "COMO SE DEFENDER",
        ):
            self.assertIn(esperado, texto)

    def test_com_falhas_consultadas(self):
        falha = {"id": "CVE-1-1", "gravidade": "alta", "resumo": "Explica.", "correcao": "2 ou mais nova"}
        falha |= {"ataques": True, "epss": 0.5, "nota": 8}
        with mock.patch.dict(falhas._memoria, {("apache:http_server", "2.4.49"): [falha]}):
            texto = relatorio.montar(ANTES, ver(ANTES)[0])
        self.assertIn("- Apache 2.4.49: 1 falhas possíveis no NVD, 1 usadas em ataques reais.", texto)
        self.assertIn("- CVE-1-1 (alta). Explica. Correção: 2 ou mais nova.", texto)

    def test_outras_ferramentas(self):
        resultado = "example.com. 80 IN A 1.1.1.1"
        texto = relatorio.montar(resultado, ver(resultado)[0])
        self.assertIn("Resultado: example.com aponta para 1.1.1.1.", texto)
        self.assertIn("RESPOSTAS", texto)
        self.assertNotIn("PORTAS", texto)
