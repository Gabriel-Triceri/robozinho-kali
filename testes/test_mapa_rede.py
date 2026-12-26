"""Mapa da rede (0.24): máquinas, tipos, redes, grupos e rótulos."""

import ipaddress
import time
import unittest

import base
import mapa_rede
from investigacao import Investigacao
from mapa_rede import MAX_NO_CIRCULO, Grupo, No, montar, rotulos
from tipo_maquina import DADOS


def scan(maquinas, comando=""):
    """Resultado do nmap com {endereço: [linhas]}."""
    partes = [f"Nmap scan report for {m}\nHost is up.\n" + "\n".join(p) for m, p in maquinas.items()]
    return (f"$ {comando}\n" if comando else "") + "\n".join(partes)


def mapa(maquinas, comando="", meus=()):
    """O Mapa de um resultado de exemplo."""
    return montar(base.explicar(scan(maquinas, comando), base.LAB), list(meus))


def rede(itens):
    """Só o que apareceria em volta de uma rede com estes nós."""
    return mapa_rede._itens(itens)


SMB = "445/tcp open microsoft-ds"
SSH = "22/tcp open ssh OpenSSH 9.6p1 Debian 3 (protocol 2.0)"


class Montar(unittest.TestCase):
    """As máquinas e o tipo de cada uma."""

    def test_menos_de_duas_nao_tem_mapa(self):
        self.assertIsNone(mapa({"10.0.0.1": [SMB]}))
        self.assertIsNone(montar(base.explicar(SMB, base.LAB), []))
        self.assertIsNone(montar(base.explicar("nmap -sV 10.0.0.0/24", base.LAB), []))

    def test_desligada_nao_entra(self):
        self.assertIsNone(mapa({"10.0.0.1": [SMB], "10.0.0.2 [host down]": []}))

    def test_portas_tipo_e_cuidado(self):
        m = mapa({"a.lab (10.0.0.1)": [SSH, SMB, "80/tcp closed http"], "10.0.0.2": ["445/tcp closed x"]})
        um, dois = m.nos
        self.assertEqual((um.nome, um.tipo, um.icone), ("a.lab", "Servidor Linux", "servidor"))
        self.assertEqual(list(um.portas), ["22/tcp", "445/tcp"])
        self.assertEqual(um.cuidado, ["SMB?"])  # sem o -sV, o nome vem só do número
        self.assertTrue(um.motivos)
        self.assertEqual((dois.tipo, dois.icone, dois.portas, dois.cuidado), ("", "duvida", {}, []))
        self.assertTrue(dois.viu_portas)

    def test_palpite_fica_com_interrogacao(self):
        topo, incerta = "PORT STATE SERVICE VERSION", "445/tcp open microsoft-ds?"
        m = mapa({"10.0.0.1": [topo, incerta], "10.0.0.2": []})
        self.assertEqual(m.nos[0].cuidado, ["SMB?"])
        certa = "139/tcp open netbios-ssn Samba smbd 4.17.12"
        self.assertEqual(mapa({"10.0.0.1": [topo, certa, incerta], "10.0.0.2": []}).nos[0].cuidado, ["SMB"])
        self.assertFalse(m.nos[1].viu_portas)

    def test_ressalva_do_tipo_continua(self):
        m = mapa({"10.0.0.1": ["554/tcp open rtsp"], "10.0.0.2": []})
        self.assertEqual((m.nos[0].tipo, m.nos[0].icone), ("Pode ser: câmera ou gravador", "camera"))

    def test_pista_de_ipv6_com_nome_nao_vai_para_a_outra(self):
        m = mapa({"10.0.0.1": [], "b.lab (fe80::1)": ["9100/tcp open jetdirect"]})
        self.assertEqual([(n.endereco, n.tipo) for n in m.nos], [("10.0.0.1", ""), ("fe80::1", "Impressora")])

    def test_arp_scan_e_nbtscan(self):
        arp = "$ sudo arp-scan -l\n10.0.0.1\t00:11:22:33:44:55\tHikvision Digital\n"
        arp += "10.0.0.2\t00:11:22:33:44:56\t(Unknown)\n999.1.1.1\t00:11:22:33:44:57\tX"
        m = montar(base.explicar(arp, base.LAB), [])
        self.assertEqual(
            [(n.endereco, n.icone) for n in m.nos], [("10.0.0.1", "camera"), ("10.0.0.2", "duvida")]
        )
        self.assertFalse(m.nos[0].viu_portas)

    def test_todo_tipo_tem_icone_e_plural(self):
        self.assertEqual({regra["tipo"] for regra in DADOS["regras"]}, set(mapa_rede.TIPOS))

    def test_grande_e_rapido(self):
        r = base.explicar(scan({f"10.0.{i // 250}.{i % 250}": [SMB] for i in range(4000)}), base.LAB)
        comeco = time.monotonic()
        m = montar(r, [])
        rotulos(m)
        self.assertLess(time.monotonic() - comeco, 2)
        self.assertGreater(len(m.nos), 2000)


class Redes(unittest.TestCase):
    """Em que faixa cada máquina fica."""

    def test_faixa_do_comando_ou_os_tres_numeros(self):
        duas = {"192.168.56.1": [], "192.168.56.2": []}
        com = mapa(duas, "nmap 192.168.56.0/24")
        self.assertEqual([(x.texto, x.centro) for x in com.redes], [("192.168.56.0/24", "Mesma faixa")])
        self.assertEqual([x.texto for x in mapa(duas).redes], ["192.168.56.x"])
        self.assertEqual([x.texto for x in mapa(duas, "nmap 10.0.0.0/24").redes], ["192.168.56.x"])
        self.assertEqual([x.texto for x in mapa(duas, "nmap 0.0.0.0/0").redes], ["192.168.56.x"])

    def test_publico_nome_e_ipv6_nao_sao_a_mesma_rede(self):
        m = mapa({"8.8.8.8": [], "10.0.0.1": [], "2001:db8::1": [], "site.lab": [], "127.0.0.1": []})
        achadas = {x.texto: (x.interna, x.centro) for x in m.redes}
        self.assertEqual(achadas["10.0.0.x"], (True, "Mesma faixa"))
        self.assertEqual(achadas["8.8.8.x"], (False, "Na internet"))
        self.assertEqual(achadas["127.0.0.x"], (False, "Mesma faixa"))
        self.assertEqual((achadas["IPv6"], achadas["Só pelo nome"]), ((False, ""), (False, "")))

    def test_este_computador_aparece_uma_vez(self):
        m = mapa({"192.168.56.10": [SSH], "192.168.56.1": [], "10.9.9.9": []}, meus=base.LAB)
        minha, outra = m.redes
        self.assertTrue(minha.tem_voce)
        self.assertFalse(outra.tem_voce)
        self.assertEqual(minha.voce.endereco, "192.168.56.10")
        self.assertEqual([n.endereco for n in minha.itens], ["192.168.56.1"])
        self.assertEqual([n.voce for n in m.nos].count(True), 1)

    def test_mesma_rede_segue_a_mascara_da_placa(self):
        duas = {"192.168.56.130": [], "192.168.56.131": []}
        for meu, mesma in (
            ("192.168.56.10/24", True),
            ("192.168.57.10/16", True),
            ("192.168.56.10/25", False),
            ("192.168.56.131/32", False),
        ):
            with self.subTest(meu=meu):
                rede = mapa(duas, "nmap 192.168.56.0/24", [ipaddress.ip_interface(meu)]).redes[0]
                self.assertEqual(rede.tem_voce, mesma)
                self.assertEqual(rede.centro, "Mesma rede" if mesma else "Mesma faixa")
        larga = mapa(
            {"10.0.0.1": [], "10.200.0.1": []}, "nmap 10.0.0.0/8", [ipaddress.ip_interface("10.0.0.5/24")]
        )
        self.assertEqual((larga.redes[0].tem_voce, larga.redes[0].centro), (False, "Mesma faixa"))


class Prova(unittest.TestCase):
    """Só entra quem respondeu, e só fica aberta a porta que continua aberta."""

    def bloco(self, ip, escondidas, *portas, ligada=""):
        return (
            f"Nmap scan report for {ip}\nHost is up{ligada}.\nNot shown: {escondidas}\n"
            + "\n".join(portas)
            + "\n"
        )

    def ler(self, *textos):
        return montar(base.explicar("\n".join(textos), base.LAB), [])

    def test_so_lista_nao_entra(self):
        linhas = "Nmap scan report for 10.0.0.1\nNmap scan report for a.lab (10.0.0.2)\n"
        self.assertIsNone(self.ler("$ nmap -sL 10.0.0.0/30", linhas))
        self.assertIsNone(self.ler(linhas))

    def test_pn_so_com_silencio_nao_entra(self):
        muda, fala = "1000 filtered tcp ports (no-response)", "1000 closed tcp ports (reset)"
        m = self.ler(
            "$ nmap -Pn 10.0.0.1-4",
            self.bloco("10.0.0.1", muda),
            self.bloco("10.0.0.2", fala),
            self.bloco("10.0.0.3", "999 filtered tcp ports (no-response)", SMB),
            self.bloco("10.0.0.4", muda, ligada=" (0.01s latency)"),
        )
        self.assertEqual([n.endereco for n in m.nos], ["10.0.0.2", "10.0.0.3", "10.0.0.4"])

    def abertas(self, depois, comando="nmap 10.0.0.0/24", antes="nmap 10.0.0.0/24"):
        """As portas de 10.0.0.1 depois do segundo scan."""
        outra = self.bloco("10.0.0.2", "1000 closed tcp ports (reset)")
        primeiro = self.bloco("10.0.0.1", "998 closed tcp ports (reset)", SMB, "4444/tcp open x")
        textos = f"$ {antes}\n{primeiro}{outra}", f"$ {comando}\n{depois}"
        inv = Investigacao("x")
        for texto in textos:
            inv.acrescentar(texto, base.explicar(texto, base.LAB), [])
        juntos = [
            list(self.ler(*textos).nos[0].portas),
            list(mapa_rede.da_investigacao(inv, []).nos[0].portas),
        ]
        self.assertEqual(juntos[0], juntos[1])
        return juntos[0]

    def test_porta_que_fechou_sai(self):
        mil = self.bloco("10.0.0.1", "1000 closed tcp ports (reset)")
        # a 4444 pode não estar entre as mil: não há prova
        self.assertEqual(self.abertas(mil), ["4444/tcp"])
        self.assertEqual(
            self.abertas(self.bloco("10.0.0.1", "65535 closed tcp ports"), "nmap -p- 10.0.0.1"), []
        )
        uma = self.bloco("10.0.0.1", "1 filtered tcp port")
        self.assertEqual(self.abertas(uma, "nmap -p 445 10.0.0.1"), ["4444/tcp"])

    def test_sem_prova_continua(self):
        mil = self.bloco("10.0.0.1", "1000 closed tcp ports (reset)")
        faltou = self.bloco("10.0.0.1", "990 closed tcp ports (reset)")
        parou = mil + "Skipping host 10.0.0.1 due to host timeout\n"
        for depois, comando in (
            (mil, "nmap 10.9.9.9"),
            (mil, "nmap --opcao-estranha 10.0.0.1"),
            (mil, "nmap -p 1-1000,http* 10.0.0.1"),
            (faltou, "nmap 10.0.0.1"),
            (parou, "nmap 10.0.0.1"),
            (self.bloco("10.0.0.1", "1000 closed udp ports"), "nmap -sU 10.0.0.1"),
        ):
            with self.subTest(comando=comando, depois=depois):
                self.assertEqual(self.abertas(depois, comando), ["445/tcp", "4444/tcp"])

    def test_aberta_de_novo(self):
        fechou = self.bloco("10.0.0.1", "1000 closed tcp ports (reset)")
        abriu = self.bloco("10.0.0.1", "999 closed tcp ports (reset)", SMB)
        self.assertIn("445/tcp", self.abertas(f"{fechou}$ nmap 10.0.0.1\n{abriu}"))


class Grupos(unittest.TestCase):
    """Redes grandes."""

    def test_ate_o_limite_ninguem_vira_grupo(self):
        self.assertFalse(any(isinstance(x, Grupo) for x in rede([No(str(i)) for i in range(MAX_NO_CIRCULO)])))

    def test_titulos_e_quem_pede_cuidado(self):
        nos = [No(f"a{i}", tipo="Computador Windows", icone="windows") for i in range(12)]
        nos += [No(f"b{i}", tipo="Impressora") for i in range(3)] + [No(f"c{i}") for i in range(5)]
        nos += [No(f"d{i}", tipo="Pode ser: câmera ou gravador") for i in range(2)]
        nos += [No("e", tipo="Impressora", cuidado=["SMB"])]
        itens = rede(nos)
        self.assertEqual(itens[0].endereco, "e")
        titulos = [x.titulo for x in itens[1:]]
        self.assertEqual(titulos[:2], ["12 computadores Windows", "3 impressoras"])
        self.assertEqual(titulos[2:], ["2 podem ser câmeras ou gravadores", "5 sem tipo definido"])

    def test_nunca_passa_do_limite_nem_perde_maquina(self):
        tipos = [*mapa_rede.TIPOS, *(f"Pode ser: {t[0].lower()}{t[1:]}" for t in mapa_rede.TIPOS), ""]
        for cuidado in ([], ["SMB"]):
            for n in (17, 25, 300):
                itens = rede([No(str(i), tipo=tipos[i % len(tipos)], cuidado=cuidado) for i in range(n)])
                self.assertLessEqual(len(itens), MAX_NO_CIRCULO)
                self.assertEqual(sum(len(x.nos) if isinstance(x, Grupo) else 1 for x in itens), n)


class Rotulos(unittest.TestCase):
    """O que se escreve no desenho."""

    def test_inteiro(self):
        m = mapa({"10.0.0.1": [], "10.0.0.20": []})
        self.assertEqual(rotulos(m)["10.0.0.20"], "10.0.0.20")

    def test_fim_do_endereco(self):
        self.assertEqual(rotulos(mapa({"10.0.0.1": [], "10.0.0.20": []}), curto=True)["10.0.0.20"], ".20")
        varias = rotulos(mapa({"10.0.0.1": [], "10.0.1.1": []}), curto=True)
        self.assertEqual((varias["10.0.0.1"], varias["10.0.1.1"]), (".0.1", ".1.1"))
        self.assertEqual(rotulos(mapa({"10.1.0.1": [], "10.2.0.1": []}), curto=True)["10.2.0.1"], "10.2.0.1")

    def test_longos_sao_curtos_e_diferentes(self):
        nome = "servidor-muito-comprido-da-empresa-"
        m = mapa({f"{nome}a.lab": [], f"{nome}b.lab": [], "2001:db8:1:2:3:4:5:6": []})
        textos = [rotulos(m, curto=True)[n.endereco] for n in m.nos]
        self.assertEqual(len(set(textos)), 3)
        self.assertTrue(all(len(t) <= mapa_rede.MAX_NOME + 4 for t in textos))

    def test_escondido_nao_tem_nada_do_original(self):
        m = mapa({"segredo.lab (10.0.0.1)": [], "8.8.8.8": [], "cofre.lab": []})
        prontos = rotulos(m, True)
        self.assertEqual(
            set(prontos.values()), {"Máquina 1", "Máquina 2", "Máquina 3", "Rede A", "Rede B", "Rede C"}
        )
        self.assertEqual([mapa_rede._letras(i) for i in (0, 25, 26, 52)], ["A", "Z", "AA", "BA"])


class DaInvestigacao(unittest.TestCase):
    """A soma de vários resultados."""

    def inv(self, *textos):
        inv = Investigacao("x")
        for t in textos:
            inv.acrescentar(t, base.explicar(t, base.LAB), [])
        return inv

    def test_junta_e_a_porta_mais_nova_vale(self):
        inv = self.inv(
            scan({"a.lab (10.0.0.1)": [SMB, "3389/tcp open ms-wbt-server"]}),
            scan({"a.lab": ["3389/tcp closed ms-wbt-server"]}),
            scan({"10.0.0.2": [SSH]}),
        )
        m = mapa_rede.da_investigacao(inv, [])
        self.assertEqual(
            [(n.endereco, list(n.portas)) for n in m.nos],
            [("10.0.0.1", ["445/tcp"]), ("10.0.0.2", ["22/tcp"])],
        )
        self.assertEqual(m.nos[0].tipo, "")  # a porta 3389 fechou

    def test_sem_este_computador(self):
        inv = self.inv(scan({"192.168.56.10": [SSH]}), scan({"192.168.56.1": [SSH]}))
        self.assertIsNone(mapa_rede.da_investigacao(inv, base.LAB))
        inv = self.inv(scan({"192.168.56.10": [], "192.168.56.1": [], "192.168.56.2": []}))
        m = mapa_rede.da_investigacao(inv, base.LAB)
        self.assertEqual([n.endereco for n in m.nos], ["192.168.56.1", "192.168.56.2"])
        self.assertTrue(m.redes[0].tem_voce)
        self.assertIsNone(mapa_rede.da_investigacao(Investigacao("vazia"), []))
