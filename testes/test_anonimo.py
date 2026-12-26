"""Texto para pedir ajuda (0.24): só entra o que está nas listas do Reconta, nunca o texto do alvo."""

import random
import re
import unittest
from unittest import mock

import base  # prepara o caminho do código, por isso vem antes

# isort: split
import anonimo
import mapa_rede

IP_A, IP_B = "192.168.56.101", "192.168.56.102"
UMA = f"""ana@kali:~$ sudo nmap -sSV -p 22,445 --script http-title,meu-segredo -oN /home/ana/x.txt {IP_A}
Nmap scan report for srv.empresa.lan ({IP_A})
Host is up (0.00036s latency).
PORT STATE SERVICE VERSION
22/tcp open ssh OpenSSH 9.6p1 Debian 3 (protocol 2.0)
80/tcp open http Portal da Ana 7.1
443/tcp filtered https
445/tcp open netbios-ssn Samba smbd 4.17.12-Debian (workgroup: EMPRESA)
| http-title: Bem-vinda ana@empresa.com
|_ http-server-header: secreto
8080/tcp open srv.interno.lan
MAC Address: 08:00:27:00:00:01 (Fabricante Raro)"""
DUAS = f"""$ nmap 192.168.56.0/24
Nmap scan report for {IP_B}
PORT STATE SERVICE
445/tcp open microsoft-ds
Nmap scan report for {IP_A}
PORT STATE SERVICE
22/tcp open ssh
23/tcp closed telnet"""


def ajuda(texto, com_mapa=True):
    """O texto de ajuda, como o balão pede."""
    r = base.explicar(texto, base.LAB)
    if com_mapa:
        r["mapa"] = mapa_rede.montar(r)
    return anonimo.para_ajuda(r)


class Texto(unittest.TestCase):
    """O que entra e o que fica de fora."""

    def test_portas_que_ninguem_olhou(self):
        lista = "$ nmap -sn 10.0.0.0/24\n" + "".join(
            f"Nmap scan report for 10.0.0.{i}\nHost is up (0.01s latency).\n" for i in (1, 2)
        )
        r = base.explicar(lista, base.LAB)
        r["mapa"] = mapa_rede.montar(r)
        texto = anonimo.para_ajuda(r)
        self.assertEqual(texto.count("As portas não foram olhadas."), 2)
        self.assertNotIn("Nenhuma porta aberta", texto)

    def test_uma_maquina(self):
        self.assertEqual(
            ajuda(UMA),
            "Preciso de ajuda com este resultado.\n"
            "Comando: nmap -sS -sV -p 22,445 --script http-title ALVO\n\n"
            "Máquina 1\n"
            "Parece: Servidor Linux\n"
            "22/tcp aberta, SSH, OpenSSH 9.6p1\n"
            "80/tcp aberta, site, outro programa\n"
            "445/tcp aberta, SMB, Samba 4.17.12\n"
            "8080/tcp aberta, outro serviço\n"
            "Portas em outros estados: 1 filtered\n\n"
            "Minha dúvida: ",
        )

    def test_sem_a_linha_da_maquina(self):
        texto = ajuda("22/tcp open ssh OpenSSH 9.6p1 Debian 3")
        self.assertIn("Máquina 1\n", texto)
        self.assertIn("22/tcp aberta, SSH, OpenSSH 9.6p1", texto)

    def test_sem_portas(self):
        self.assertEqual(ajuda("nmap -sV 192.168.56.101"), "")

    def test_palpite(self):
        self.assertIn("445/tcp aberta, SMB (palpite)\n", ajuda(DUAS))

    def test_mesma_numeracao_do_mapa(self):
        r = base.explicar(DUAS, base.LAB)
        r["mapa"] = mapa_rede.montar(r)
        rotulos = mapa_rede.rotulos(r["mapa"], esconder=True)
        partes = anonimo.para_ajuda(r).split("\n\n")
        dela = {p.split("\n")[0]: p for p in partes}
        self.assertIn("22/tcp", dela[rotulos[IP_A]])
        self.assertIn("445/tcp", dela[rotulos[IP_B]])
        self.assertLess(partes.index(dela["Máquina 1"]), partes.index(dela["Máquina 2"]))

    def test_limites(self):
        portas = "\n".join(f"{p}/tcp open http" for p in range(1, 33))
        maquinas = "\n".join(f"Nmap scan report for 10.0.0.{i}\n{portas}" for i in range(1, 43))
        texto = ajuda(maquinas)
        self.assertEqual(len(re.findall(r"^Máquina \d+$", texto, re.M)), 40)
        self.assertEqual(texto.count("e mais 2 portas"), 40)
        self.assertIn("\n\ne mais 2 máquinas\n\n", texto)
        self.assertTrue(texto.endswith("\n\nMinha dúvida: "))

    def test_numero_de_porta_impossivel(self):
        texto = ajuda("Nmap scan report for 10.0.0.1\n5511999998888/tcp open ssh\n99999/tcp open ssh")
        self.assertNotIn("99999", texto)
        self.assertIn("Nenhuma porta aberta vista.", texto)

    def test_versao_que_parece_endereco(self):
        for versao in ("Apache httpd 10.20.30.40", "Samba smbd 10.20.30.40", "OpenSSH 10.20.30.40"):
            texto = ajuda(f"Nmap scan report for {IP_A}\n22/tcp open ssh {versao}")
            self.assertNotIn("10.20", texto)
            self.assertIn("outro programa", texto)


class Comandos(unittest.TestCase):
    """O comando fica só com a ferramenta e as opções conhecidas."""

    def conferir(self, comando, esperado):
        self.assertEqual(anonimo._comando(comando), esperado, comando)

    def test_nmap(self):
        for comando, esperado in (
            ("nmap -p- -T4 -A 10.0.0.5", "nmap -p- -T4 -A ALVO"),
            ("nmap -Taggressive -Pn -PS22,80 a.com b.com", "nmap -PS22,80 -Pn -T4 ALVO"),
            ("nmap -p http,intranet a.com", "nmap -p PORTAS ALVO"),
            ("nmap -iL clientes.txt -oA ana --exclude 10.0.0.9 -e eth0", "nmap ALVO"),
            ("nmap --script-args user=ana,pass=x --proxies http://a:b@c a.com", "nmap ALVO"),
            (
                "nmap --script=vuln,/home/ana/x.nse --min-rate 1000 a.com",
                "nmap --script vuln --min-rate 1000 ALVO",
            ),
            ("nmap --host-timeout ana --max-retries 5511999998888 a.com", "nmap ALVO"),
            ("nmap -D 10.0.0.7 -S 10.0.0.8 --spoof-mac Apple --opcao-ana a.com", "nmap ALVO"),
            ("nmap -sV a.com | grep ana > /home/ana/x", "nmap -sV ALVO"),
            ('nmap -sV "ana', "nmap ALVO"),
        ):
            self.conferir(comando, esperado)

    def test_outras(self):
        for comando, esperado in (
            ("rustscan -a 10.0.0.5 -p 80,443 -- -sV -oN ana", "rustscan -p 80,443 -- -sV ALVO"),
            ("masscan 10.0.0.0/8 -p80,443 --rate=1000 -oJ ana.json", "masscan -p 80,443 --rate 1000 ALVO"),
            ("snmpwalk -v2c -c segredo 10.0.0.5", "snmpwalk ALVO"),
            ("dnsrecon -r 10.0.0.1-10.0.0.9", "dnsrecon ALVO"),
        ):
            self.conferir(comando, esperado)


class NadaVaza(unittest.TestCase):
    """Toda palavra do texto de ajuda está em uma lista conhecida ou é um número."""

    def test_palavras_marcadas(self):
        marcas = [f"Xq{letra}zw" for letra in "ABCDEFGHIJKL"]
        sorte = random.Random(24)
        servicos = ("http", "ssh", "ssl/{}", "{}", "{}?", "microsoft-ds?", "tcpwrapped")
        programas = (
            "Apache httpd 2.4.49 (({}))",
            "{} 1.2.3",
            "Samba smbd 4.17.12-{}",
            "",
            "({})",
            "OpenSSH {}",
        )
        comandos = (
            "nmap -sV {}",
            "nmap -{} -p {} {}",
            "nmap --script {},{} {}",
            "nmap --top-ports={} {}",
            "nmap -oN {} --{} {} {}",
            "rustscan -a {} -p {}",
            "masscan {} --rate {} --{}={}",
        )

        def marcar(modelo):
            return re.sub(r"\{\}", lambda _: sorte.choice(marcas), modelo)

        for _ in range(150):
            linhas = [marcar("$ " + sorte.choice(comandos))]
            for i in range(sorte.randint(1, 3)):
                linhas.append(marcar(f"Nmap scan report for {{}}.lan (10.9.8.{i + 1})"))
                for porta in range(20, 24):
                    estado = sorte.choice(("open", "closed", "open|filtered"))
                    linhas.append(
                        marcar(f"{porta}/tcp {estado} {sorte.choice(servicos)} {sorte.choice(programas)}")
                    )
                linhas += [
                    marcar("| http-title: {} OS: Windows"),
                    marcar("MAC Address: 08:00:27:00:00:01 ({})"),
                ]
            texto = ajuda("\n".join(linhas))
            self.assertTrue(texto)
            for proibido in (*marcas, "10.9.8", "08:00", ".lan"):
                self.assertNotIn(proibido.lower(), texto.lower(), "\n".join(linhas))

    def test_tipo_e_so_o_da_lista(self):
        r = base.explicar(DUAS, base.LAB)
        r["mapa"] = mapa_rede.montar(r)
        for no in r["mapa"].nos:
            no.tipo = "Servidor da Ana"
        self.assertNotIn("Ana", anonimo.para_ajuda(r))

    def test_texto_cortado_avisa(self):
        with mock.patch.object(anonimo.por_servico, "cortado", return_value=True):
            self.assertIn("Só o começo foi lido.", ajuda(DUAS))


if __name__ == "__main__":
    unittest.main()
