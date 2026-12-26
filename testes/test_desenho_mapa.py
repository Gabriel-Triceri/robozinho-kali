"""Desenho do mapa da rede (0.24): nada em cima de nada, em qualquer tamanho."""

import unittest
from unittest import mock

import base
import mapa_rede
from mapa_rede import Mapa, No, Rede

try:
    import cairo

    import desenho_mapa as d

    TEM_DESENHO = True
except (ImportError, ValueError):
    TEM_DESENHO = False

TAMANHOS = ((320, 300, 13), (1000, 640, 14), (1920, 1080, 22))
TIPOS = [*mapa_rede.TIPOS, "", "Pode ser: câmera ou gravador"]


def porta(numero, nome):
    """O bloco de uma porta aberta, com o que o desenho usa."""
    return {
        "tipo": "porta",
        "titulo": f"{numero}/tcp",
        "estado": "open",
        "nome_servico": nome,
        "servico": nome,
    }


def nos(n, comeco="192.168.56."):
    """Máquinas de exemplo, uma de cada tipo."""
    return [
        No(
            f"{comeco}{100 + i}",
            tipo=TIPOS[i % len(TIPOS)],
            cuidado=["SMB"] if i % 3 else [],
            viu_portas=True,
        )
        for i in range(n)
    ]


def mapa(*quantas, voce=False):
    """Um mapa com uma rede para cada número."""
    redes, todos = [], []
    for k, n in enumerate(quantas):
        novos = nos(n, f"192.168.{56 + k}.")
        redes.append(Rede(f"192.168.{56 + k}.0/24", mapa_rede._itens(novos), tem_voce=voce and not k))
        todos += novos
    return Mapa(redes, todos)


@unittest.skipUnless(TEM_DESENHO, "sem as bibliotecas gráficas")
class Desenho(unittest.TestCase):
    """Mede as caixas do desenho e confere a imagem."""

    def tela(self, larg, alt):
        return cairo.Context(cairo.ImageSurface(cairo.FORMAT_RGB24, larg, alt))

    def confere(self, m, larg, alt, letra, sem_faltar=True, progresso=None):
        """Mede as caixas de tudo que foi desenhado."""
        planos, resto = d.planejar(self.tela(larg, alt), m, larg, alt, letra=letra, progresso=progresso)
        caixas = []
        for p in planos:
            caixas += [p.pilula, *d._caixas(p)]
            if sem_faltar:
                self.assertTrue(all(x.textos for x in p.pecas))
        self.assertTrue(planos)
        self.assertTrue(d._livres(caixas))
        self.assertTrue(all(d._dentro(q, (0, 0, larg, alt - (letra * 1.5 if resto else 0))) for q in caixas))
        return planos, resto

    def test_nada_se_sobrepoe(self):
        for n in (1, 2, 3, 7, 16, 60):
            for voce in (False, True):
                for larg, alt, letra in TAMANHOS:
                    with self.subTest(n=n, voce=voce, larg=larg):
                        self.confere(mapa(n, voce=voce), larg, alt, letra)

    def test_nada_se_sobrepoe_com_o_anel(self):
        for quantas in ((1,), (3,), (7,), (16,), (60,), (7, 3, 2, 1)):
            for larg, alt, letra in TAMANHOS:
                with self.subTest(quantas=quantas, larg=larg):
                    m = mapa(*quantas, voce=True)
                    progresso = {no.endereco: i % 6 for i, no in enumerate(m.nos)}
                    planos, _ = self.confere(m, larg, alt, letra, progresso=progresso)
                    self.assertTrue(all((x.visto is None) == x.voce for p in planos for x in p.pecas))

    def test_quanto_foi_visto(self):
        a, b = No("a"), No("b")
        self.assertEqual(d._visto([a], {}, False), (None, ""))
        self.assertEqual(d._visto([a], {"a": 3}, False), (0.6, "Visto: 3 de 5"))
        self.assertEqual(d._visto([a], {"a": 9}, False), (1, "Tudo visto"))
        self.assertEqual(d._visto([a, b], {"a": 5}, True), (0.5, "Visto: 1 de 2 máquinas"))
        self.assertEqual(d._visto([a, b], {"a": 5, "b": 5}, True), (1, "Tudo visto"))

    def test_progresso_muda_o_desenho(self):
        m = mapa(3)
        antes = d.png(m)
        _, escritos = self.escritos(m, True, {no.endereco: 2 for no in m.nos})
        self.assertIn("Visto: 2 de 5", escritos)
        self.assertIn(d.VISTO[0], escritos)
        self.assertNotIn("192", escritos)
        _, escritos = self.escritos(m, False)
        self.assertNotIn("Visto", escritos)
        self.assertNotIn(d.VISTO[0], escritos)
        self.assertEqual(d.png(m, progresso={}), antes)

    def test_varias_redes(self):
        for quantas in ((2, 3), (5, 1, 4), (7, 3, 2, 1), (16,) * 6, (1,) * 30):
            for larg, alt, letra in TAMANHOS:
                with self.subTest(quantas=quantas, larg=larg):
                    planos, resto = self.confere(mapa(*quantas, voce=True), larg, alt, letra)
                    self.assertEqual(len(planos) + resto, len(quantas))
                    self.assertLessEqual(len(planos), d.MAX_REDES)

    def test_mostra_tudo_quando_cabe(self):
        m = mapa(7, voce=True)
        for no in m.nos:
            no.nome = "web.acme.lan"
            no.portas = {
                f"{p}/tcp": porta(p, nome) for p, nome in ((22, "ssh"), (80, "http"), (445, "microsoft-ds?"))
            }
        for larg, alt, letra in ((1000, 600, 14), (1400, 900, 16), (1400, 1050, 24)):
            planos, _ = self.confere(m, larg, alt, letra)
            self.assertEqual(planos[0].escrever, d.TUDO)
        self.assertEqual(self.confere(m, 320, 300, 13)[0][0].escrever, d.SO_ENDERECO)
        _, escritos = self.escritos(m, False)
        for texto in ("192.168.56.101", "web.acme.lan", "22\u00a0SSH, 80\u00a0site"):
            self.assertIn(texto, escritos)
        _, escritos = self.escritos(m, True)
        self.assertIn("22\u00a0SSH", escritos)
        self.assertNotRegex(escritos, r"192|acme")

    def test_muitas_portas(self):
        no = No("a", portas={f"{p}/tcp": porta(p, "ssh") for p in range(1, 13)})
        t = d._servicos(self.tela(9, 9), no, 14)
        self.assertRegex(t.get_text(), "e\u00a0mais\u00a0\\d+$")
        self.assertLessEqual(t.get_line_count(), 2)
        self.assertFalse(t.is_ellipsized())

    def test_relatorio_com_quatro_redes(self):
        for quantas in ((3, 2), (7, 5, 3, 2), (16,) * 4):
            m, c = mapa(*quantas, voce=True), self.tela(1400, 1050)
            letra = d._melhor_letra(c, m, 1400, 1050, False, 24)
            planos, resto = self.confere(m, 1400, 1050, letra)
            self.assertEqual((len(planos), resto), (len(quantas), 0))

    def test_servico_escondido_nao_leva_nome(self):
        m = mapa(2)
        nomes = "ssh", "dc01.acme.lan", "ssl/maria-pc", "ssl/http"
        m.nos[0].portas = {f"{p}/tcp": porta(p, nome) for p, nome in enumerate(nomes, 1)}
        _, escritos = self.escritos(m, True)
        self.assertNotRegex(escritos, "acme|maria")
        self.assertIn("1\u00a0SSH, 2, 3, 4\u00a0site", escritos)
        _, escritos = self.escritos(m, False)
        self.assertIn("2\u00a0dc01.acme.lan", escritos)

    def test_pequeno_so_tem_a_pilula(self):
        for larg, alt in ((50, 50), (149, 900), (900, 60), (20, 20), (1, 1)):
            with self.subTest(larg=larg, alt=alt):
                m = mapa(16, 3, voce=True)
                planos, resto = d.planejar(self.tela(larg, alt), m, larg, alt)
                self.assertEqual((planos[0].pecas, resto), ([], 1))
                self.assertTrue(d._dentro(planos[0].pilula, (0, 0, larg, alt)))
                self.assertEqual(d.desenhar(self.tela(larg, alt), m, larg, alt, d.CORES), [])

    def test_so_o_desenho(self):
        with mock.patch.object(d, "_texto", wraps=d._texto) as texto:
            d.png(mapa(3), so_desenho=True)
        escritos = [chamada.args[1] for chamada in texto.call_args_list]
        self.assertFalse({"Mapa da rede", d.CUIDADO, *d.LEGENDA} & set(escritos))

    def test_nomes_longos_no_balao(self):
        muitos = [No(f"servidor-comprido-{i}.empresa.lab") for i in range(16)]
        m = Mapa([Rede("Só pelo nome", muitos, interna=False, centro="")], muitos)
        self.confere(m, 320, 300, 13, sem_faltar=False)

    def test_tamanho_minusculo_nao_quebra(self):
        for larg, alt in ((1, 1), (60, 40), (150, 900)):
            d.desenhar(self.tela(larg, alt), mapa(16, 3, voce=True), larg, alt, d.CORES)

    def test_cliques(self):
        m = mapa(3, voce=True)
        achados = d.desenhar(self.tela(1000, 640), m, 1000, 640, d.CORES)
        self.assertEqual([id(x[3]) for x in achados], [id(x) for x in m.redes[0].itens])
        m.redes[0].voce = eu = No("192.168.56.10", voce=True, cuidado=["SMB"])
        m.nos.append(eu)
        self.assertIs(d.desenhar(self.tela(1000, 640), m, 1000, 640, d.CORES)[0][3], eu)

    def escritos(self, m, esconder, progresso=None):
        """Todos os textos que vão para a imagem."""
        with mock.patch.object(d, "_texto", wraps=d._texto) as texto:
            imagem = d.png(m, esconder=esconder, progresso=progresso)
        return imagem, " ".join(chamada.args[1] for chamada in texto.call_args_list)

    def test_png_escondido(self):
        m = mapa(5, 20, voce=True)
        for no in m.nos:
            no.nome = "segredo.lab"
        imagem, escritos = self.escritos(m, True)
        self.assertNotRegex(escritos, r"\d\.\d|segredo|\.1\d\d")
        self.assertIn("Máquina 1", escritos)
        self.assertIn("Rede A", escritos)
        self.assertTrue(imagem.startswith(b"\x89PNG"))
        self.assertFalse(any(x in imagem for x in (b"tEXt", b"iTXt", b"zTXt", b"tIME")))

    def test_legenda_e_marcacao(self):
        maus = [No("<b>x&</b>.lab"), No("<span size='999999'>")]
        m = Mapa([Rede("Só pelo nome", maus, interna=False, centro="")], maus, cortado=True)
        _, escritos = self.escritos(m, False)
        for frase in ("Mapa da rede", d.CUIDADO, d.CORTADO, *d.LEGENDA, "<b>x&</b>.lab"):
            self.assertIn(frase, escritos)
        self.assertNotIn("Mesma rede", escritos)

    def test_nao_afirma_que_nao_ha_porta(self):
        self.assertEqual(d._portas(No("a")), "Portas não vistas")
        self.assertEqual(d._portas(No("a", viu_portas=True)), "Nenhuma aberta")
        self.assertEqual(d._portas(No("a", portas={"1/tcp": {}})), "1 porta")

    def test_cores_iguais_as_do_tema(self):
        fonte = (base.Path(d.__file__).parent / "estilo.py").read_text(encoding="utf-8").split('"escuro"')[0]
        for nome, cor in d.CORES.items():
            self.assertIn(f'{nome}="{cor}"', fonte)

    def test_todo_icone_existe(self):
        self.assertLessEqual({icone for icone, _ in mapa_rede.TIPOS.values()}, set(d.ICONES))
