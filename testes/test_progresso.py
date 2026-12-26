"""O que já foi visto de cada máquina e o que falta (0.24): só marca o que o resultado prova."""

import time
import unittest
from pathlib import Path

import base  # prepara o caminho do código, por isso vem antes

# isort: split
import mapa_rede
import progresso as p
import relatorio
import relatorio_arquivo as arq
import scan_salvo
from motor import preparar
from test_relatorio_arquivo import com

A, B, C = "192.168.56.101", "192.168.56.102", "192.168.56.103"
REDE = "192.168.56.0/24"


def maquina(
    ip, linhas="22/tcp open ssh", escondidas="999 closed tcp ports (reset)", ligada=" (0.01s latency)"
):
    """O trecho do nmap para uma máquina."""
    resto = f"Not shown: {escondidas}\n" if escondidas else ""
    return f"Nmap scan report for {ip}\nHost is up{ligada}.\n{resto}PORT STATE SERVICE\n{linhas}\n"


def scan(comando, *maquinas):
    """Um resultado inteiro com o comando dele."""
    return f"$ {comando}\n" + "\n".join(maquinas) + "\nNmap done: 256 IP addresses (2 hosts up)"


def par(comando, **dados):
    """O mesmo resultado para A e B."""
    return scan(comando, maquina(A, **dados), maquina(B, **dados))


def calcular(*textos, marcados=(), meus=()):
    """O progresso depois de mostrar estes textos."""
    rs = [base.explicar(t, base.LAB) for t in textos]
    return p.calcular(rs, mapa_rede._mapa(rs, list(meus)), marcados)


def vistos(progresso, m=A):
    """As chaves já vistas de uma máquina."""
    return {x.chave for x in progresso[m] if x.visto}


def passo(progresso, chave, m=A):
    """Um dos cinco passos."""
    return next(x for x in progresso[m] if x.chave == chave)


class Prova(unittest.TestCase):
    """Cada item só é marcado com prova."""

    def test_o_que_cada_comando_prova(self):
        todas = "65534 closed tcp ports (reset)"
        udp = {"linhas": "161/udp open snmp", "escondidas": "999 closed udp ports"}
        for comando, dados, esperado in (
            (f"nmap {REDE}", {}, {p.COMUNS}),
            (f"nmap --top-ports 2000 {REDE}", {"escondidas": "1999 closed tcp ports"}, {p.COMUNS}),
            (f"nmap -F {REDE}", {"escondidas": "99 closed tcp ports"}, set()),
            (f"nmap -p 22 {REDE}", {"escondidas": ""}, set()),
            (f"nmap -p- {REDE}", {"escondidas": todas}, {p.COMUNS, p.TODAS}),
            (f"nmap -p 1-65535 {REDE}", {"escondidas": todas}, {p.COMUNS, p.TODAS}),
            (f"nmap -p- --exclude-ports 80 {REDE}", {"escondidas": "65533 closed tcp ports"}, set()),
            (f"nmap -p- {REDE}", {}, set()),  # o total não combina com o comando
            (f"nmap -sV {REDE}", {}, {p.COMUNS, p.VERSAO}),
            (f"nmap -A -p 22 {REDE}", {"escondidas": ""}, {p.VERSAO}),
            (f"sudo nmap -sU {REDE}", udp, {p.UDP}),
            (f"sudo nmap -sU -p 161 {REDE}", {**udp, "escondidas": ""}, set()),
            (f"sudo nmap -sA {REDE}", {}, set()),
            (f"nmap -F --exclude-ports 80 {REDE}", {"escondidas": "98 closed tcp ports"}, set()),
            (f"nmap --exclude-ports 80 {REDE}", {"escondidas": "998 closed tcp ports"}, set()),
            (f"nmap -sV --version-light {REDE}", {}, {p.COMUNS, p.VERSAO}),
            (f"nmap -sV --script http-title {REDE}", {}, {p.COMUNS, p.VERSAO}),
            (f"nmap {REDE} -oN saida.txt | tee a.txt", {}, {p.COMUNS}),
            (f"nmap -sn {REDE} && nmap -p- {REDE}", {}, set()),
            (f"nmap --opcao-estranha {REDE}", {}, set()),
            ("nmap 10.0.0.0/24", {}, set()),
            (f"nmap {REDE} --exclude {A}", {}, set()),
            ("nmap $REDE", {}, set()),
        ):
            with self.subTest(comando=comando):
                self.assertEqual(vistos(calcular(par(comando, **dados))), {p.REDE, *esperado})

    def test_detalhes(self):
        self.assertEqual(passo(calcular(par(f"nmap {REDE}")), p.COMUNS).detalhe, "1 aberta")
        rapido = calcular(par(f"nmap -F {REDE}", escondidas="99 closed tcp ports"))
        self.assertEqual(passo(rapido, p.COMUNS).detalhe, "só 100 portas vistas")
        algumas = calcular(par(f"nmap -p 22 {REDE}", escondidas=""))
        self.assertEqual(passo(algumas, p.COMUNS).detalhe, "só algumas portas")
        self.assertEqual(passo(algumas, p.TODAS).detalhe, "demora")

    def test_comando_sem_resultado_nao_marca(self):
        texto = f"$ nmap -p- {REDE}\n" + par(f"nmap {REDE}")
        self.assertEqual(vistos(calcular(texto)), {p.REDE, p.COMUNS})

    def test_resultado_de_outro_comando_nao_herda_o_anterior(self):
        texto = f"ana@kali:~$ nmap -p- {REDE}\nana@kali:~$ cat velho.txt\n" + maquina(A) + maquina(B)
        self.assertEqual(vistos(calcular(texto)), {p.REDE})

    def test_sem_o_comando(self):
        progresso = calcular(maquina(A) + maquina(B, escondidas="65534 closed tcp ports (reset)"))
        self.assertEqual(vistos(progresso), {p.REDE})
        self.assertEqual(passo(progresso, p.COMUNS).detalhe, p.SEM_COMANDO)
        self.assertEqual(vistos(progresso, B), {p.REDE, p.COMUNS, p.TODAS})  # o total já é a prova

    def test_tempo_esgotado_e_scan_interrompido(self):
        parada = (
            f"Nmap scan report for {A}\nHost is up (0.01s latency).\nSkipping host {A} due to host timeout\n"
        )
        self.assertEqual(vistos(calcular(scan(f"nmap -p- {REDE}", parada, maquina(B)))), {p.REDE})
        so_ligada = f"Nmap scan report for {A}\nHost is up (0.01s latency).\n"
        self.assertEqual(vistos(calcular(f"$ nmap {REDE}\n{so_ligada}{maquina(B)}")), {p.REDE})

    def test_pn_nao_prova_que_respondeu(self):
        muda = f"Nmap scan report for {A}\nHost is up.\nAll 1000 scanned ports on {A} are in ignored states.\nNot shown: 1000 filtered tcp ports (no-response)\n"
        progresso = calcular(scan(f"nmap -Pn {REDE}", muda, maquina(B), maquina(C)))
        self.assertNotIn(A, progresso)  # nem entra no mapa
        self.assertIn(p.REDE, vistos(progresso, B))

    def test_so_lista_nao_e_resposta(self):
        lista = f"$ nmap -sL {REDE}\nNmap scan report for {A}\nNmap scan report for {B}\nNmap done: 2 IP addresses"
        self.assertEqual(calcular(lista), {})  # não há mapa

    def test_arp_scan(self):
        linhas = "\n".join(f"{ip}\t08:00:27:00:00:0{i}\tVendor" for i, ip in enumerate((A, B)))
        self.assertEqual(vistos(calcular(f"$ sudo arp-scan -l\n{linhas}")), {p.REDE})

    def test_versao(self):
        vazia = {"linhas": "80/tcp closed http"}
        progresso = calcular(par(f"nmap {REDE}", **vazia))
        self.assertEqual(passo(progresso, p.VERSAO), p.Passo(p.VERSAO, True, "sem porta aberta"))
        nova = par(f"nmap -p 8080 {REDE}", linhas="8080/tcp open http", escondidas="")
        progresso = calcular(par(f"nmap -sV {REDE}"), nova)
        falta = passo(progresso, p.VERSAO)
        self.assertEqual((falta.visto, falta.detalhe, falta.portas), (False, "falta em 1 de 2", (8080,)))
        self.assertEqual(falta.comando, f"nmap -sV -p 8080 {A}")

    def test_porta_de_impressora_nao_conta_na_versao(self):
        pula = "o nmap pula a 9100, de impressora"
        for comando, visto in ((f"nmap {REDE}", False), (f"nmap -sV {REDE}", True)):
            progresso = calcular(par(comando, linhas="9100/tcp open jetdirect"))
            self.assertEqual(passo(progresso, p.VERSAO), p.Passo(p.VERSAO, visto, pula))
            self.assertNotIn(p.VERSAO, [x.chave for x in p.resumo(progresso)])
        duas = "80/tcp open http\n9100/tcp open jetdirect"
        falta = passo(calcular(par(f"nmap {REDE}", linhas=duas)), p.VERSAO)
        self.assertEqual((falta.visto, falta.portas, falta.comando), (False, (80,), f"nmap -sV -p 80 {A}"))
        self.assertEqual(passo(calcular(par(f"nmap -sV {REDE}", linhas=duas)), p.VERSAO).detalhe, pula)

    def test_udp_sem_resposta_clara(self):
        dados = {
            "linhas": "161/udp open|filtered snmp",
            "escondidas": "999 open|filtered udp ports (no-response)",
        }
        udp = passo(calcular(par(f"sudo nmap -sU {REDE}", **dados)), p.UDP)
        self.assertEqual((udp.visto, udp.detalhe), (False, "sem resposta clara"))
        dados["linhas"] = "161/udp open snmp"
        self.assertTrue(passo(calcular(par(f"sudo nmap -sU {REDE}", **dados)), p.UDP).visto)

    def test_rustscan_e_masscan(self):
        abertas = f"Open {A}:22\nOpen {B}:22"
        rust = f"{abertas}\n[~] Starting Script(s)"
        com_nmap = f"{rust}\n[~] Starting Nmap 7.99\n{maquina(A, escondidas='')}{maquina(B, escondidas='')}Nmap done: 2"
        achadas = f"Discovered open port 22/tcp on {A}\nDiscovered open port 22/tcp on {B}"
        mass = f"{achadas}\nrate:  0.00-kpps, 100.00% done, waiting 3-secs, found=2"
        for texto, esperado in (
            (f"$ rustscan -a {A},{B}\n{rust}", {p.COMUNS, p.TODAS}),
            (f"$ rustscan -a {A},{B} -- -sV\n{com_nmap}", {p.COMUNS, p.TODAS, p.VERSAO}),
            (f"$ rustscan -a {A},{B} -- -sV\n{rust}", {p.COMUNS, p.TODAS}),
            (f"$ rustscan -a {A},{B}\n{abertas}", set()),  # não diz se terminou
            (f"$ rustscan -a {A},{B}\n{abertas}\n^C", set()),
            (f"$ rustscan -a {A},{B}\n{rust}\n^C", set()),
            (f"$ sudo masscan -p1-65535 {REDE}\n{achadas}", set()),
            (f"$ sudo masscan -p1-65535 {REDE}\n{achadas}\nrate: 0.10-kpps,  3.00% done, found=2\n^C", set()),
            (f"$ nmap -sV -p- -v {REDE}\n{achadas}\n^C", set()),
            (f"$ rustscan -a {A},{B} -p 22\n{rust}", set()),
            (f"$ rustscan -a {A},{B} -r 1-1000\n{rust}", set()),
            (f"$ sudo masscan -p1-65535 {REDE} --rate 1000\n{mass}", {p.COMUNS, p.TODAS}),
            (f"$ sudo masscan -p22,80 {REDE}\n{mass}", set()),
            (f"$ sudo masscan -p1-65535 {REDE} --shard 1/2\n{mass}", set()),
        ):
            with self.subTest(texto=texto):
                self.assertEqual(vistos(calcular(texto)) - {p.REDE}, esperado)

    def test_nmap_com_v_nao_vira_masscan(self):
        texto = f"$ nmap -p- -v {A}\nDiscovered open port 22/tcp on {A}"
        r = base.explicar(texto, base.LAB)
        self.assertEqual(r["ferramenta"], "nmap")
        self.assertTrue(r["portas"])

    def test_nmap_interrompido(self):
        todas = {"escondidas": "65534 closed tcp ports"}
        inteiro = f"$ nmap -p- {REDE}\n{maquina(A, **todas)}{maquina(B, **todas)}"
        self.assertIn(p.TODAS, vistos(calcular(inteiro + "Nmap done: 2")))
        for fim in ("^C", "QUITTING!", "SYN Stealth Scan Timing: About 3.10% done; ETC: 10:20"):
            self.assertEqual(vistos(calcular(inteiro + fim)), {p.REDE}, fim)
        andamento = "SYN Stealth Scan Timing: About 3.10% done; ETC: 10:20\n"
        completo = scan(f"nmap -p- -v {REDE}", andamento + maquina(A, **todas), maquina(B, **todas))
        self.assertIn(p.TODAS, vistos(calcular(completo)))

    def test_conta_que_falta(self):
        self.assertEqual(vistos(calcular(par(f"nmap -p- {REDE}", escondidas=""))), {p.REDE})
        self.assertIn(p.TODAS, vistos(calcular(par(f"nmap -p- --open {REDE}", escondidas=""))))

    def test_comando_falso_no_meio_do_resultado(self):
        falso = maquina(A, escondidas="65534 closed tcp ports")
        normal = par(f"nmap {REDE}")
        no_meio = f"$ nmap -F {REDE}\n{maquina(A, escondidas='99 closed tcp ports')}$ nmap -sV -p- {REDE}\n{falso}{maquina(B)}"
        for texto in (
            no_meio,
            f"{normal}\n$ curl http://{A}\n<p>oi</p>\n$ nmap -sV -p- {A}\n{falso}",
            f"$ nmap {B}\n{maquina(B)}Nmap done: 1\n$ nmap -sV -p- {A}\n{falso}Nmap done: 1",  # confira o alvo
        ):
            self.assertFalse({p.TODAS, p.VERSAO} & vistos(calcular(texto)), texto)

    def test_marcado_e_este_computador(self):
        progresso = calcular(par(f"nmap {REDE}"), marcados={(A, p.TODAS), (A, p.COMUNS)})
        self.assertEqual(passo(progresso, p.TODAS), p.Passo(p.TODAS, True, "marcado por você"))
        self.assertEqual(passo(progresso, p.COMUNS).detalhe, "1 aberta")  # a prova vale mais
        self.assertEqual(p.vistos(progresso[A]), 3)
        texto = scan(f"nmap {REDE}", *(maquina(x) for x in (A, B, "192.168.56.10")))
        self.assertEqual(set(calcular(texto, meus=base.LAB)), {A, B})
        self.assertEqual(p.calcular([], None), {})


class Comandos(unittest.TestCase):
    """O que falta vem com um comando seguro, ou sem nenhum."""

    def test_por_maquina_e_em_grupo(self):
        progresso = calcular(
            par(f"nmap -sn {REDE}", linhas="22/tcp open ssh\n9999/tcp open x", escondidas="")
        )
        comandos = [x.comando for x in progresso[A]]
        self.assertEqual(
            comandos,
            [
                "",
                f"nmap {A}",
                f"nmap -sV -p 22,9999 {A}",
                f"nmap -p- {A}",
                f"sudo nmap -sU --top-ports 100 {A}",
            ],
        )
        lista = p.resumo(progresso)
        self.assertEqual([x.chave for x in lista], [p.COMUNS, p.VERSAO, p.TODAS, p.UDP])
        self.assertEqual(lista[2].texto, "Ver todas as portas em 2 máquinas")
        self.assertEqual(lista[2].comando, "nmap -p- 192.168.56.101,102")
        self.assertEqual(lista[2].enderecos, [A, B])

    def test_porta_incomum_entra_no_grupo(self):
        progresso = calcular(
            par(f"nmap -p- {REDE}", linhas="64999/tcp open x", escondidas="65534 closed tcp ports")
        )
        self.assertEqual(p.resumo(progresso)[0].comando, "nmap -sV -p 64999 192.168.56.101,102")

    def test_no_maximo_vinte(self):
        texto = scan("nmap 192.168.56.0/24", *(maquina(f"192.168.56.{i}") for i in range(20, 77)))
        falta = p.resumo(calcular(texto))[0]
        self.assertEqual(
            (falta.texto, len(falta.enderecos)), ("Ver a versão dos programas em 20 das 57 máquinas", 20)
        )

    def test_sem_comando(self):
        publicos = scan("nmap 8.8.8.0/24", maquina("8.8.8.8"), maquina("8.8.8.9"))
        progresso = calcular(publicos)
        self.assertEqual(passo(progresso, p.TODAS, "8.8.8.8").detalhe, p.NA_INTERNET)
        proxy = par(f"proxychains nmap -sT -Pn {REDE}")
        nomes = scan("nmap a.lab b.lab", maquina("a.lab"), maquina("b.lab"))
        local = scan("nmap -6 fe80::1 fe80::2", maquina("fe80::1"), maquina("fe80::2"))
        desconfia = f"$ nmap {A}\n{maquina(A)}\n$ nmap {B}\n{maquina(B)}"
        for texto in (publicos, proxy, nomes, local, desconfia):
            progresso = calcular(texto)
            self.assertTrue(progresso)
            self.assertFalse([x for passos in progresso.values() for x in passos if x.comando], texto)
            self.assertEqual(p.resumo(progresso), [])

    def test_ipv6_nao_se_mistura(self):
        seis = scan("nmap -6 fd00::1 fd00::2", maquina("fd00::1"), maquina("fd00::2"))
        self.assertEqual(p.resumo(calcular(seis))[1].comando, "nmap -6 -p- fd00::1 fd00::2")
        falta = p.resumo(calcular(seis, par(f"nmap {REDE}")))[1]
        self.assertEqual((falta.texto, falta.enderecos), ("Ver todas as portas em 2 das 4 máquinas", [A, B]))

    def test_trezentas_maquinas(self):
        texto = scan("nmap 10.0.0.0/16", *(maquina(f"10.0.{i // 200}.{i % 200 + 1}") for i in range(300)))
        r = base.explicar(texto, [])
        mapa = mapa_rede.montar(r, [])
        inicio = time.perf_counter()
        self.assertEqual(len(p.calcular([r] * 5, mapa)), 300)
        self.assertLess(time.perf_counter() - inicio, 2)


class Servicos(unittest.TestCase):
    """Serviços abertos que outra ferramenta sabe olhar."""

    LINHAS = (
        "53/udp open domain\n80/tcp open http nginx 1.2.3\n137/udp open netbios-ns\n139/tcp open netbios-ssn Samba\n"
        "161/udp open snmp\n445/tcp open netbios-ssn Samba\n5985/tcp open http Microsoft HTTPAPI httpd 2.0\n8443/tcp open ssl/http nginx"
    )

    def olhar(self, *textos, ip=A):
        rs = [base.explicar(t, base.LAB) for t in textos]
        no = next(n for n in mapa_rede._mapa(rs, []).nos if n.endereco == ip)
        return {x.chave: x for x in p.servicos_para_olhar(rs, no)}

    def test_o_que_falta(self):
        achados = self.olhar(par(f"nmap -sV {REDE}", linhas=self.LINHAS))
        self.assertEqual(
            {k: x.comando for k, x in achados.items()},
            {
                "Site": f"whatweb http://{A}",
                "Site com TLS": f"sslscan {A}:8443",
                "SMB": f"smbclient -N -L //{A}",
                "SNMP": f"snmpwalk -v2c -c public {A} 1.3.6.1.2.1.1",
                "DNS": "",
                "NetBIOS": f"nbtscan {A}",
            },
        )
        self.assertFalse(any(x.visto for x in achados.values()))

    def test_visto_so_na_mesma_maquina_e_porta(self):
        rede = par(f"nmap -sV {REDE}", linhas=self.LINHAS)
        site = "$ whatweb http://{}\nhttp://{} [200 OK] nginx[1.2.3], IP[{}]"
        um = self.olhar(rede, site.format(A, A, A))["Site"]
        self.assertEqual(
            (um.visto, um.detalhe, um.comando), (False, "porta 8443", f"whatweb https://{A}:8443")
        )
        segundo = f"{A}:8443"
        dois = self.olhar(
            rede, site.format(A, A, A), site.format(segundo, segundo, A).replace("http:", "https:")
        )
        self.assertTrue(dois["Site"].visto)
        self.assertFalse(dois["Site com TLS"].visto)
        self.assertFalse(self.olhar(rede, site.format(B, B, B))["Site"].visto)
        pastas = "$ smbclient -N -L //{}\nSharename Type Comment\n--------- ---- -------\npublico Disk"
        self.assertTrue(self.olhar(rede, pastas.format(A))["SMB"].visto)
        self.assertFalse(self.olhar(rede, pastas.format(B))["SMB"].visto)
        falhou = f"$ smbclient -N -L //{A}\ndo_connect: Connection to {A} failed (Error NT_STATUS_IO_TIMEOUT)"
        self.assertFalse(self.olhar(rede, falhou)["SMB"].visto)

    def test_palpite_e_sem_comando(self):
        self.assertEqual(
            self.olhar(par(f"nmap {REDE}", linhas="80/tcp open http"))["Site"].detalhe, "palpite"
        )
        publico = scan("nmap -sV 8.8.8.0/24", maquina("8.8.8.8", self.LINHAS), maquina("8.8.8.9"))
        proxy = par(f"proxychains nmap -sT -sV {REDE}", linhas=self.LINHAS)
        for texto, ip in ((publico, "8.8.8.8"), (proxy, A)):
            achados = self.olhar(texto, ip=ip)
            self.assertEqual(len(achados), 6)
            self.assertFalse(any(x.comando for x in achados.values()))


class DeArquivo(unittest.TestCase):
    """O comando gravado no scan salvo vale como prova, e não aparece na tela."""

    AMOSTRAS = Path(__file__).parent / "amostras"
    TOPO = "# Nmap 7.94 scan initiated Fri Dec 25 19:17:38 2026 as: "

    def ler(self, texto):
        texto = preparar(texto)[0]
        return texto, base.explicar(texto, base.LAB)

    def test_os_tres_formatos(self):
        ip = "172.30.0.11"
        for nome, esperado in (
            ("antes", {p.COMUNS, p.VERSAO}),
            ("depois_semv", {p.COMUNS}),
            ("depois_rapido", None),
        ):
            for fim in ("nmap", "xml", "gnmap"):
                caminho = self.AMOSTRAS / f"scan_{nome}.{fim}"
                for original in (scan_salvo.abrir(caminho), caminho.read_text()):  # aberto, ou com o cat
                    with self.subTest(arquivo=caminho.name):
                        texto, r = self.ler(original)
                        self.assertEqual(len(r["comandos"]), len(r["secoes"]))
                        self.assertTrue(r["comandos"][0].startswith("nmap -"))
                        progresso = p.calcular([r], mapa_rede.montar(r, []))
                        if esperado is None:
                            self.assertNotIn(p.COMUNS, vistos(progresso, ip))
                            self.assertEqual(passo(progresso, p.COMUNS, ip).detalhe, "só 100 portas vistas")
                        else:
                            self.assertEqual(vistos(progresso, ip), {p.REDE, *esperado})
                        self.assertFalse([b for b in r["blocos"] if "Nmap as" in str(b)])
                        self.assertFalse([x for x in r["desconhecidas"] if "Nmap as" in x])
                        self.assertNotIn("Nmap as", relatorio.montar(texto, r))
                        inv = com()
                        inv.acrescentar(texto, r, [])
                        self.assertNotIn("Nmap as", arq.montar(inv, ".html").decode())
                        self.assertIn("comando não selecionado", inv.itens[0].comando)

    def comando(self, gravado, antes="", depois=""):
        return self.ler(f"{antes}{self.TOPO}{gravado}\n{maquina(A)}{maquina(B)}{depois}")[1]["comandos"]

    def test_comando_limpo(self):
        self.assertEqual(self.comando("/usr/lib/nmap/nmap --privileged -sV " + REDE), [f"nmap -sV {REDE}"])
        com_senha = self.comando(f"nmap --script-args user=ana,pass=Hunter2 {REDE}")
        self.assertNotIn("Hunter2", com_senha[0])
        for estranho in ("rm -rf /", 'nmap "sem fim', "nmap " + "a" * 5000):
            self.assertEqual(self.comando(estranho), [""], estranho)

    def test_na_duvida_nao_escolhe(self):
        outro = f"{self.TOPO}nmap -p- {REDE}\n{maquina(A)}"
        self.assertEqual(self.comando(f"nmap {REDE}", depois=outro), [""])
        self.assertEqual(self.comando(f"nmap {REDE}", antes=maquina(A)), [""])
        self.assertEqual(self.comando(f"nmap {REDE}", antes=f"$ nmap -p- {A}\n"), [""])


class Relatorio(unittest.TestCase):
    """A tabela junta o que foi visto e o que falta."""

    def test_uma_tabela_so(self):
        inv = com(par(f"nmap {REDE}"))
        inv.marcados.add((A, p.TODAS))
        texto = arq.montar(inv, ".md").decode()
        self.assertIn("| Máquina | Comuns | Versão | Todas | UDP | Falta ver |", texto)
        self.assertNotIn("| Máquina | Falta ver |", texto)
        self.assertIn(
            f"| {A} | visto | falta | marcado à mão | falta | versão da 22/tcp, as portas UDP |", texto
        )
        self.assertIn(
            f"| {B} | visto | falta | falta | falta | versão da 22/tcp, as portas menos comuns", texto
        )
        for ips, comeco in (((A, B), "192.168.56.0/24"), (("8.8.8.8", "8.8.8.9"), "8.8.8.0/24")):
            rapido = scan(f"nmap -F {comeco}", *(maquina(x, escondidas="99 closed tcp ports") for x in ips))
            linhas = arq.montar(com(rapido), ".md").decode()
            self.assertIn("as portas mais comuns (só 100 vistas), versão da 22/tcp", linhas)
            self.assertNotIn("Montar um comando", linhas)
            self.assertIn(f"{ips[0]} e {ips[1]} |", linhas)  # sempre na ordem do resultado
        self.assertIn("O que falta não quer dizer que está seguro.", texto)

    def test_uma_maquina_fica_como_era(self):
        texto = arq.montar(com(base.META), ".md").decode()
        self.assertIn("| Máquina | Falta ver |", texto)
        self.assertNotIn("| Comuns |", texto)


if __name__ == "__main__":
    unittest.main()
