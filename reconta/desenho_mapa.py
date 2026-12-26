"""Desenha o mapa da rede com o Cairo: na tela, na imagem salva e no relatório.

Os textos vêm de fora: vão para o Pango sempre como texto simples, e nunca como marcação.
"""

import io
import math
from dataclasses import dataclass, field, replace

import cairo
import gi

gi.require_version("Pango", "1.0")
gi.require_version("PangoCairo", "1.0")
from gi.repository import Pango, PangoCairo  # noqa: E402

import mapa_rede  # noqa: E402
import por_servico  # noqa: E402

AMARELO = "#d9a300"  # contorno de quem pede cuidado, igual nos dois temas
VERDE, VERDE_NO_ESCURO = "#2f9e62", "#4fc98a"  # arco do que já foi visto
CORES = dict(  # as do tema claro de estilo.TEMAS, que só abre com o GTK
    fundo="#f7fafb",
    tinta="#15202a",
    suave="#53636f",
    linha="#d3dde4",
    borda="#b4c3cd",
    aviso="#fbedc8",
    alvo="#e1e9f4",
    botao="#14506f",
    letra="#ffffff",
    letra_aviso="#6b4a00",
    letra_ok="#17573a",
    campo="#ffffff",
)
# o que se escreve de cada máquina, do mais completo ao mais curto
TUDO, SEM_SERVICOS, SEM_NOME, SO_ENDERECO, CURTO = range(5)
MAX_PORTAS = 5  # de cada máquina
MAX_IPS = 3  # de cada grupo
PASSOS = 5  # o que há para ver em cada máquina, como em progresso.py
ANEL = 1.26  # raio de fora do anel, em raios do círculo
MAX_REDES = 4  # em um desenho
RAIOS = (2.35, 2.1, 1.85, 1.6, 1.4, 1.2, 1.0, 0.85, 0.7, 0.55)  # do círculo, em tamanhos de letra
RAIO_GRANDE = 1.2  # menor que isso, é melhor escrever menos
RAIO_BOM = 14  # em pontos da tela: menor que isso, é melhor mostrar menos redes
LADO_MINIMO = 150  # abaixo disso, só a pílula
VAO = 5  # espaço mínimo entre duas caixas
LEGENDA = (
    "As linhas dizem só que estão na mesma faixa de endereços. Não mostram cabos.",
    "O tipo é uma suposição.",
)
VISTO = "Verde: quanto já foi visto", "Conta só o que você mostrou ao Reconta."
CUIDADO = "Tem algo para ver com cuidado"
CORTADO = "O texto era grande demais. Pode haver mais máquinas."


@dataclass
class Peca:
    """Um círculo do desenho com os textos dele, já medidos."""

    item: object  # No, Grupo ou None, quando é este computador
    icone: str
    textos: list  # Pango.Layout, de cima para baixo
    larg: float = 0
    alt: float = 0
    voce: bool = False
    x: float = 0
    y: float = 0
    lugar: str = "abaixo"  # onde ficam os textos: abaixo, acima, direita ou esquerda
    visto: float | None = None  # parte já vista, de 0 a 1. None não tem anel
    fim: str = ""  # cor da última linha, quando ela é a do que já foi visto

    def fora(self, raio):
        """O raio com o anel, se houver."""
        return raio if self.visto is None else raio * ANEL

    def caixa_texto(self, raio):
        """(x, y, largura, altura) dos textos."""
        vao, raio = max(VAO, raio * 0.18) + 0.5, self.fora(raio)
        if self.lugar == "direita":
            return self.x + raio + vao, self.y - self.alt / 2, self.larg, self.alt
        if self.lugar == "esquerda":
            return self.x - raio - vao - self.larg, self.y - self.alt / 2, self.larg, self.alt
        y = self.y - raio - vao - self.alt if self.lugar == "acima" else self.y + raio + vao
        return self.x - self.larg / 2, y, self.larg, self.alt


@dataclass
class Nomes:
    """Os rótulos do desenho."""

    inteiros: dict
    curtos: dict
    esconder: bool
    progresso: dict  # {endereço: de 0 a 5}


@dataclass
class Plano:
    """Onde fica cada coisa de uma rede."""

    raio: float
    x: float
    y: float
    centro: list  # Pango.Layout da pílula
    larg: float
    alt: float
    pecas: list[Peca] = field(default_factory=list)
    escrever: int = CURTO  # o nível dos textos
    bom: bool = True  # todos os textos couberam, com círculos de um tamanho confortável

    @property
    def pilula(self):
        """(x, y, largura, altura) da pílula central."""
        return self.x - self.larg / 2, self.y - self.alt / 2, self.larg, self.alt


def desenhar(c, mapa, larg, alt, cores, esconder=False, letra=13, progresso=None):
    """Desenha o mapa em um contexto do Cairo e devolve [(x, y, raio, No ou Grupo)], para os cliques.

    cores é um tema de estilo.TEMAS. letra é o tamanho do texto: maior no modo apresentação. Quando não há
    espaço para tipo e portas, escreve só o endereço. O fundo fica por conta de quem chama.
    progresso é {endereço: quanto já foi visto, de 0 a 5}: cada máquina que está nele ganha um anel.
    """
    planos, resto = planejar(c, mapa, larg, alt, esconder, letra, progresso)
    for plano in planos:
        _desenhar_rede(c, plano, cores)
    if resto and min(larg, alt) >= LADO_MINIMO:
        aviso = _texto(c, f"e mais {resto} rede{'s' if resto > 1 else ''}", letra)
        w, h = aviso.get_pixel_size()
        _escrever(c, aviso, (larg - w) / 2, alt - h - letra * 0.3, cores["suave"])
    return [(p.x, p.y, p.fora(plano.raio), p.item) for plano in planos for p in plano.pecas if p.item]


def png(mapa, larg=1400, alt=900, esconder=False, letra=16, so_desenho=False, progresso=None):
    """A imagem do mapa em PNG (bytes), sempre no tema claro.

    Com so_desenho, sai sem o título e sem a legenda, para uma página que já traz os dois em texto.
    """
    folha = cairo.ImageSurface(cairo.FORMAT_RGB24, int(larg), int(alt))
    c = cairo.Context(folha)
    _cor(c, CORES["fundo"])
    c.paint()
    if so_desenho:
        _na_melhor_letra(c, mapa, larg, alt, esconder, letra, progresso)
    else:
        _com_legenda(c, mapa, larg, alt, esconder, letra, progresso)
    saida = io.BytesIO()
    folha.write_to_png(saida)
    return saida.getvalue()


def _com_legenda(c, mapa, larg, alt, esconder, letra, progresso):
    """O título, o desenho e a legenda, de cima para baixo."""
    margem = letra * 1.5
    titulo = _texto(c, "Mapa da rede", letra * 1.5, negrito=True)
    _escrever(c, titulo, margem, margem, CORES["tinta"])
    topo = margem + titulo.get_pixel_size()[1] + letra * 0.5
    base = _legenda(c, mapa, larg, alt, letra, margem, progresso)
    c.save()
    c.translate(0, topo)
    _na_melhor_letra(c, mapa, larg, base - topo - letra * 0.5, esconder, letra, progresso)
    c.restore()


def _na_melhor_letra(c, mapa, larg, alt, esconder, letra, progresso):
    """Desenha com a letra que mostra mais."""
    letra = _melhor_letra(c, mapa, larg, alt, esconder, letra, progresso)
    desenhar(c, mapa, larg, alt, CORES, esconder, letra, progresso)


def _melhor_letra(c, mapa, larg, alt, esconder, letra, progresso=None):
    """A maior letra que mostra mais redes e, com o mesmo número delas, mais textos."""

    def falta(tamanho):
        planos, resto = planejar(c, mapa, larg, alt, esconder, tamanho, progresso)
        return resto, max(plano.escrever for plano in planos)

    return min((letra, letra * 0.85, letra * 0.7), key=falta)


def _legenda(c, mapa, larg, alt, letra, margem, progresso):
    """Escreve a legenda no pé da imagem e devolve o y em que ela começa."""
    frases = [*(VISTO if progresso else ()), CUIDADO, *LEGENDA, *([CORTADO] if mapa.cortado else [])]
    marcas = {VISTO[0]: _marca_visto, CUIDADO: _marca_cuidado}
    bola, linhas, x = letra * 1.5, [[]], margem
    for frase in frases:
        t = _texto(c, frase, letra * 0.95, larg=larg - 2 * margem - bola)
        w = t.get_pixel_size()[0] + (bola if frase in marcas else 0)
        if linhas[-1] and x + w > larg - margem:
            linhas.append([])
            x = margem
        linhas[-1].append((x, t, marcas.get(frase)))
        x += w + letra * 2
    alturas = [max(t.get_pixel_size()[1] for _, t, _ in linha) + letra * 0.3 for linha in linhas]
    y = base = alt - margem - sum(alturas)
    for linha, altura in zip(linhas, alturas, strict=True):
        for x, t, marca in linha:
            if marca:
                marca(c, x + letra * 0.5, y + t.get_pixel_size()[1] / 2, letra * 0.4)
                x += bola
            _escrever(c, t, x, y, CORES["suave"])
        y += altura
    return base


def _marca_cuidado(c, x, y, raio):
    """O círculo amarelo da legenda."""
    c.new_path()
    c.arc(x, y, raio, 0, 2 * math.pi)
    _pintar(c, CORES["aviso"], AMARELO, 2)


def _marca_visto(c, x, y, raio):
    """O anel da legenda."""
    _anel(c, x, y, raio * 1.2, raio * 0.5, 0.6, CORES)


# ---- Planejar ----


def planejar(c, mapa, larg, alt, esconder=False, letra=13, progresso=None):
    """([Plano], quantas redes ficaram de fora). O último fica guardado no mapa: a tela redesenha muito."""
    itens = [(rede.texto, rede.tem_voce, id(rede.voce), *map(id, rede.itens)) for rede in mapa.redes]
    progresso = dict(progresso or {})
    chave = larg, alt, esconder, letra, itens, progresso
    guardado = getattr(mapa, "_plano", None)
    if not guardado or guardado[0] != chave:
        guardado = mapa._plano = chave, _planejar(c, mapa, larg, alt, esconder, letra, progresso)
    return guardado[1]


def _planejar(c, mapa, larg, alt, esconder, letra, progresso):
    """Mostra menos redes quando elas não cabem bem."""
    inteiros, curtos = mapa_rede.rotulos(mapa, esconder), mapa_rede.rotulos(mapa, esconder, True)
    nomes = Nomes(inteiros, curtos, esconder, progresso)
    total = len(mapa.redes)
    if min(larg, alt) < LADO_MINIMO:
        return [_so_pilula(c, mapa.redes[0], nomes, larg, alt, letra)], total - 1
    for n in range(min(total, MAX_REDES), 0, -1):
        resto = total - n
        livre = alt - (letra * 2 if resto else 0)
        for areas in _areas(n, larg, livre):
            planos = []
            for rede, area in zip(mapa.redes, areas, strict=False):
                planos.append(_plano(c, rede, area, nomes, letra))
                if n > 1 and not planos[-1].bom:
                    break
            else:
                return planos, resto
    return [], total


def _so_pilula(c, rede, nomes, larg, alt, letra):
    """O Plano de um desenho pequeno demais para os círculos. Sem espaço nem para o texto, fica vazia."""
    tamanho = letra
    while tamanho >= 4:
        textos, w, h = _medir_pilula(c, rede, nomes, tamanho)
        if w <= larg - 4 and h <= alt - 4:
            return Plano(0, larg / 2, alt / 2, textos, w, h, bom=False)
        tamanho -= 1
    return Plano(0, larg / 2, alt / 2, [], max(0, larg - 4), max(0, min(alt - 4, letra)), bom=False)


def _areas(n, larg, alt):
    """Jeitos de dividir o desenho em até quatro partes, cada uma como (x, y, largura, altura)."""
    if n == 1:
        return [[(0, 0, larg, alt)]]
    w, h = larg / 2, alt / 2
    if n == 2:
        lados, pilha = [(0, 0, w, alt), (w, 0, w, alt)], [(0, 0, larg, h), (0, h, larg, h)]
        return [lados, pilha] if larg >= alt * 1.3 else [pilha, lados]
    if n == 3:
        return [[(0, 0, w, h), (w, 0, w, h), (w / 2, h, w, h)]]
    return [[(0, 0, w, h), (w, 0, w, h), (0, h, w, h), (w, h, w, h)]]


def _plano(c, rede, area, nomes, letra):
    """O melhor Plano de uma rede: com todos os textos se couber, e com os maiores círculos que der."""
    margem = letra * 0.6
    x, y, larg, alt = area
    area = x + margem, y + margem, larg - 2 * margem, alt - 2 * margem
    centro = _pilula(c, rede, nomes, area[2], letra)
    grandes = [f for f in RAIOS if f >= RAIO_GRANDE]
    niveis = []
    if larg >= letra * 27:
        for escrever in (TUDO, SEM_SERVICOS, SEM_NOME):
            niveis += [(escrever, letra, grandes), (escrever, max(10, letra * 0.85), grandes)]
    menor = max(10, letra * 0.8)
    for escrever in (SO_ENDERECO, CURTO):
        niveis += [(escrever, letra, grandes), (escrever, menor, RAIOS)]
    for escrever, tamanho, raios in niveis:
        pecas = _pecas(c, rede, nomes, tamanho, escrever)
        if sum(p.larg * p.alt for p in pecas) > area[2] * area[3] * 0.6:
            continue  # nem vale tentar
        for fator in raios:
            for forma, lados in FORMAS:
                plano = _colocar(centro, pecas, area, fator * letra, forma, letra, lados)
                if _cabe(plano, area):
                    plano.bom, plano.escrever = plano.raio >= RAIO_BOM, escrever
                    return plano
    return _sem_alguns_textos(centro, pecas, area, letra)


def _sem_alguns_textos(centro, pecas, area, letra):
    """Último caso: os círculos cabem, e o texto que bateria em outro não é escrito."""
    for fator in (*RAIOS[4:], 0.4, 0.3):
        plano = _colocar(centro, pecas, area, fator * letra, _arcos, letra, FORA)
        circulos = [_quadro(p, plano.raio) for p in plano.pecas]
        if _livres([plano.pilula, *circulos]) and all(_dentro(q, area) for q in circulos):
            break
    ocupado = [plano.pilula, *circulos]
    for p in plano.pecas:
        caixa = p.caixa_texto(plano.raio)
        if _dentro(caixa, area) and not any(_bate(caixa, outra) for outra in ocupado):
            ocupado.append(caixa)
        else:
            p.textos = []
    plano.bom = False
    return plano


def _pilula(c, rede, nomes, larg, letra):
    """(textos, largura, altura) da pílula. Em uma área estreita, a letra diminui."""
    tamanho = letra
    while True:
        pronta = _medir_pilula(c, rede, nomes, tamanho)
        if pronta[1] <= larg * 0.42 or tamanho <= 9:
            return pronta
        tamanho -= 1


def _medir_pilula(c, rede, nomes, letra):
    """(textos, largura, altura) da pílula com este tamanho de letra."""
    textos = [_texto(c, rede.centro, letra * 0.92)] if rede.centro else []
    textos.append(_texto(c, nomes.inteiros[rede.texto], letra, negrito=True, mono=bool(rede.centro)))
    larg = max(t.get_pixel_size()[0] for t in textos) + letra * 2
    return textos, larg, sum(t.get_pixel_size()[1] for t in textos) + letra * 0.9


def _pecas(c, rede, nomes, letra, escrever):
    """As peças em volta da rede, com os textos medidos. Este computador é a primeira."""
    pecas = []
    if rede.tem_voce or rede.voce:
        textos = [_texto(c, "você", letra, negrito=True)]
        if escrever < SO_ENDERECO:
            if rede.voce and not nomes.esconder:
                textos.append(_texto(c, nomes.inteiros[rede.voce.endereco], letra, negrito=True, mono=True))
            textos.append(_texto(c, "Seu computador", letra))
        pecas.append(Peca(rede.voce, "voce", textos, voce=True, lugar="acima"))
    for item in rede.itens:
        grupo = isinstance(item, mapa_rede.Grupo)
        textos = (_do_grupo if grupo else _da_maquina)(c, item, nomes, letra, escrever)
        peca = Peca(item, item.icone, textos)
        peca.visto, frase = _visto(item.nos if grupo else [item], nomes.progresso, grupo)
        if frase and escrever == TUDO:
            textos.append(_texto(c, frase, letra * 0.92, negrito=True))
            peca.fim = "letra_ok" if peca.visto == 1 else "botao"
        pecas.append(peca)
    for p in pecas:
        tamanhos = [t.get_pixel_size() for t in p.textos]
        p.larg, p.alt = max(w for w, _ in tamanhos), sum(h for _, h in tamanhos)
    return pecas


def _visto(nos, progresso, grupo):
    """(parte já vista, frase) de uma máquina ou de um grupo, ou (None, "") sem essa informação."""
    if not any(no.endereco in progresso for no in nos):
        return None, ""
    passos = [max(0, min(PASSOS, progresso.get(no.endereco, 0))) for no in nos]
    parte = sum(passos) / (PASSOS * len(nos))
    if parte == 1:
        return 1, "Tudo visto"
    if grupo:  # conta só as que não têm mais nada para ver
        return parte, f"Visto: {passos.count(PASSOS)} de {len(nos)} máquinas"
    return parte, f"Visto: {passos[0]} de {PASSOS}"


def _da_maquina(c, no, nomes, letra, escrever):
    """Os textos de uma máquina: endereço, nome, tipo e portas, até onde o nível deixa."""
    rotulo = (nomes.curtos if escrever == CURTO else nomes.inteiros)[no.endereco]
    textos = [_texto(c, rotulo, letra, negrito=True, mono=True)]
    if escrever >= SO_ENDERECO:
        return textos
    if no.nome and escrever < SEM_NOME and not nomes.esconder:
        textos.append(_texto(c, mapa_rede.encurtado(no.nome), letra * 0.92))
    textos.append(_texto(c, no.tipo or "Não sei dizer", letra * 0.92, larg=letra * 11))
    if escrever == TUDO and no.portas:
        textos.append(_servicos(c, no, letra * 0.92, nomes.esconder))
    else:
        textos.append(_texto(c, _portas(no), letra * 0.92))
    return textos


def _do_grupo(c, grupo, nomes, letra, escrever):
    """Os textos de um grupo: quantas são, e os primeiros endereços se couberem."""
    if escrever >= SO_ENDERECO:
        return [_texto(c, f"×{len(grupo.nos)}", letra, negrito=True)]
    textos = [_texto(c, grupo.titulo, letra, negrito=True, larg=letra * 13)]
    if escrever < SEM_NOME:
        rotulos = nomes.inteiros if escrever == TUDO else nomes.curtos
        ips = [rotulos[no.endereco] for no in grupo.nos[:MAX_IPS]]
        resto = [f"e mais {len(grupo.nos) - MAX_IPS}"] if len(grupo.nos) > MAX_IPS else []
        linhas = [*ips, *resto] if escrever == TUDO else [" ".join([", ".join(ips), *resto])]
        textos += [_texto(c, linha, letra * 0.92, larg=letra * 15) for linha in linhas]
    return textos


def _servicos(c, no, letra, esconder=False):
    """As portas com o serviço, como "22 SSH, 445 SMB?", em até duas linhas. As de cuidado têm preferência."""
    nome = mapa_rede.servico_conhecido if esconder else por_servico.nome_curto
    ordem = sorted(no.portas, key=lambda p: not por_servico._familia(no.portas[p])[1].get("cuidado"))
    for n in range(min(len(ordem), MAX_PORTAS), 0, -1):
        partes = []
        for porta in sorted(ordem[:n], key=por_servico.ordem_porta):
            escrito = f"{por_servico.numero(porta)} {mapa_rede.encurtado(nome(no.portas[porta]))}".strip()
            partes.append(escrito.replace(" ", "\u00a0"))  # o número não se separa do serviço
        texto = ", ".join(partes)
        if len(ordem) > n:
            texto += f" e\u00a0mais\u00a0{len(ordem) - n}"
        t = _texto(c, texto, letra, larg=letra * 16)
        if not t.is_ellipsized():
            break
    return t


def _portas(no):
    """ "3 portas", "Nenhuma aberta" ou o aviso de que o scan não olhou."""
    if n := len(no.portas):
        return "1 porta" if n == 1 else f"{n} portas"
    return "Nenhuma aberta" if no.viu_portas else "Portas não vistas"


def _angulos(n, comeco, rx, ry):
    """Pontos de uma elipse, com o mesmo ângulo entre eles."""
    voltas = [comeco + 2 * math.pi * i / n for i in range(n)]
    return [(rx * math.sin(a), -ry * math.cos(a)) for a in voltas]


def _arcos(n, comeco, rx, ry):
    """Pontos de uma elipse, com a mesma distância entre eles."""
    passos = 240
    curva = _angulos(passos, 0, rx, ry)
    soma = [0.0]
    for (x1, y1), (x2, y2) in zip(curva, [*curva[1:], curva[0]], strict=True):
        soma.append(soma[-1] + math.hypot(x2 - x1, y2 - y1))
    pontos, j = [], 0
    for i in range(n):
        quer = soma[-1] * (comeco / (2 * math.pi) + i / n)
        while soma[j + 1] < quer:
            j += 1
        pontos.append(curva[j])
    return pontos


def _dois_aneis(n, comeco, rx, ry):
    """Um ponto fora e outro dentro, para caber mais."""
    fora = _angulos(n, comeco, rx, ry)
    return [(x * 0.62, y * 0.62) if i % 2 else (x, y) for i, (x, y) in enumerate(fora)]


def _colunas(n, comeco, rx, ry):
    """Uma coluna de cada lado. Se sobrar uma peça, ela fica embaixo, no meio."""
    topo = [] if comeco else [(0, -ry)]
    resto = n - len(topo)
    lado, sobra = resto // 2, resto % 2
    alto = ry * (0.75 if topo or sobra else 1)
    ys = [alto * (2 * i / (lado - 1) - 1) if lado > 1 else 0 for i in range(lado)]
    return topo + [(rx, y) for y in ys] + [(0, ry)] * sobra + [(-rx, y) for y in reversed(ys)]


# onde ficam os textos: embaixo; na metade de cima, em cima; ou ao lado, nas peças das pontas
EMBAIXO, FORA, AO_LADO = range(3)
FORMAS = [
    (forma, lados)
    for lados in (EMBAIXO, FORA, AO_LADO)
    for forma in (_angulos, _arcos, _colunas, _dois_aneis)
]


def _lugar(p, x, y, raio, rx, lados):
    """De que lado do círculo ficam os textos de uma peça que está em x, y."""
    if p.voce:
        return "acima"
    if lados == AO_LADO and abs(x) > rx * 0.45:
        return "direita" if x > 0 else "esquerda"
    if y < 0 and (lados != EMBAIXO or abs(x) < p.larg / 2 + raio * 0.6):
        return "acima"
    return "abaixo"


def _colocar(centro, pecas, area, raio, forma, letra, lados):
    """Um Plano com os círculos em volta da pílula, no meio da área."""
    x, y, larg, alt = area
    textos, w, h = centro
    n = len(pecas)
    comeco = 0 if pecas[0].voce else math.pi / n
    fora = max(p.fora(raio) for p in pecas)
    ry = min(alt / 2 - fora, letra * (16 if n > 2 else 9))
    rx = min(larg / 2 - fora, ry * 2, letra * 29)
    ry = min(ry, rx * 1.25)
    for _ in range(5):
        pontos = forma(n, comeco, max(rx, 1), max(ry, 1))
        plano = Plano(raio, 0, 0, textos, w, h)
        for p, (px, py) in zip(pecas, pontos, strict=True):
            lugar = _lugar(p, px, py, fora, rx, lados)
            plano.pecas.append(replace(p, x=px, y=py, lugar=lugar))
        caixas = [plano.pilula, *_caixas(plano)]
        cima, baixo = min(q[1] for q in caixas), max(q[1] + q[3] for q in caixas)
        esquerda, direita = min(q[0] for q in caixas), max(q[0] + q[2] for q in caixas)
        if baixo - cima <= alt and direita - esquerda <= larg:
            break
        ry -= max(0, baixo - cima - alt) / 2
        rx -= max(0, direita - esquerda - larg) / 2
    dx, dy = x + larg / 2 - (esquerda + direita) / 2, y + alt / 2 - (cima + baixo) / 2
    plano.x, plano.y = dx, dy
    for p in plano.pecas:
        p.x, p.y = p.x + dx, p.y + dy
    return plano


def _quadro(p, raio):
    """O quadrado em volta do círculo, com o anel e o sinal de cuidado."""
    raio = p.fora(raio)
    return p.x - raio, p.y - raio, 2 * raio, 2 * raio


def _caixas(plano):
    """As caixas dos círculos e dos textos."""
    caixas = [_quadro(p, plano.raio) for p in plano.pecas]
    return caixas + [p.caixa_texto(plano.raio) for p in plano.pecas if p.textos]


def _bate(a, b):
    """As duas caixas se encostam?"""
    return (
        a[0] < b[0] + b[2] + VAO
        and b[0] < a[0] + a[2] + VAO
        and a[1] < b[1] + b[3] + VAO
        and b[1] < a[1] + a[3] + VAO
    )


def _livres(caixas):
    """Nenhuma caixa encosta em outra?"""
    return not any(_bate(a, b) for i, a in enumerate(caixas) for b in caixas[:i])


def _dentro(caixa, area):
    """A caixa está toda dentro da área?"""
    x, y, w, h = area
    return (
        caixa[0] >= x - 1
        and caixa[1] >= y - 1
        and caixa[0] + caixa[2] <= x + w + 1
        and caixa[1] + caixa[3] <= y + h + 1
    )


def _cabe(plano, area):
    """Tudo cabe na área, sem nada em cima de nada e sem linha por cima de texto?"""
    caixas = _caixas(plano)
    if not all(_dentro(q, area) for q in caixas) or not _livres([plano.pilula, *caixas]):
        return False
    return not any(_cruza(plano, p, q) for p in plano.pecas for q in _alheias(plano, p))


def _alheias(plano, p):
    """As caixas que a linha de uma peça não pode cruzar: as das outras, e o texto dela mesma."""
    outras = [_quadro(o, plano.raio) for o in plano.pecas if o is not p]
    return outras + [o.caixa_texto(plano.raio) for o in plano.pecas]


def _cruza(plano, p, caixa):
    """A linha do centro até a borda do círculo passa por dentro da caixa?"""
    x1, y1 = plano.x, plano.y
    tamanho = math.hypot(p.x - x1, p.y - y1) or 1
    parte = max(0, 1 - p.fora(plano.raio) / tamanho)
    entra, sai = 0.0, 1.0
    for comeco, d, menor, maior in (
        (x1, (p.x - x1) * parte, caixa[0], caixa[0] + caixa[2]),
        (y1, (p.y - y1) * parte, caixa[1], caixa[1] + caixa[3]),
    ):
        if abs(d) < 1e-9:
            if not menor < comeco < maior:
                return False
            continue
        a, b = sorted(((menor - comeco) / d, (maior - comeco) / d))
        entra, sai = max(entra, a), min(sai, b)
    return entra < sai


# ---- Desenhar ----


def _cor(c, hexa):
    """Usa uma cor escrita como #14506f."""
    c.set_source_rgb(*(int(hexa[i : i + 2], 16) / 255 for i in (1, 3, 5)))


def _pintar(c, dentro, contorno, largura):
    """Preenche e contorna o caminho atual."""
    _cor(c, dentro)
    c.fill_preserve()
    _cor(c, contorno)
    c.set_line_width(largura)
    c.stroke()


def _texto(c, texto, tamanho, negrito=False, mono=False, larg=None):
    """Um texto medido, pronto para escrever. Com larg, quebra em até duas linhas."""
    t = PangoCairo.create_layout(c)
    fonte = Pango.FontDescription()
    fonte.set_family("monospace" if mono else "sans-serif")
    fonte.set_absolute_size(tamanho * Pango.SCALE)
    if negrito:
        fonte.set_weight(Pango.Weight.BOLD)
    t.set_font_description(fonte)
    t.set_alignment(Pango.Alignment.CENTER)
    t.set_text(texto, -1)
    if larg and t.get_pixel_size()[0] > larg:
        t.set_width(int(larg * Pango.SCALE))
        t.set_wrap(Pango.WrapMode.WORD_CHAR)
        t.set_height(-2)
        t.set_ellipsize(Pango.EllipsizeMode.END)
    return t


def _escrever(c, t, x, y, cor):
    """Escreve um texto com o canto de cima em x, y."""
    _cor(c, cor)
    c.move_to(x - t.get_pixel_extents()[1].x, y)
    PangoCairo.show_layout(c, t)


def _empilhar(c, textos, caixa, cores, lugar="abaixo"):
    """Escreve os textos um embaixo do outro, dentro da caixa. Ao lado do círculo, encostam nele."""
    x, y, larg, _ = caixa
    parte = {"direita": 0, "esquerda": 1}.get(lugar, 0.5)
    lado = {"direita": Pango.Alignment.LEFT, "esquerda": Pango.Alignment.RIGHT}
    for t, cor in zip(textos, cores, strict=True):
        t.set_alignment(lado.get(lugar, Pango.Alignment.CENTER))
        w, h = t.get_pixel_size()
        _escrever(c, t, x + (larg - w) * parte, y, cor)
        y += h


def _desenhar_rede(c, plano, cores):
    """Linhas primeiro, depois a pílula, os círculos e os textos."""
    c.set_line_cap(cairo.LINE_CAP_ROUND)
    c.set_line_join(cairo.LINE_JOIN_ROUND)
    traco = max(1.2, min(2.5, plano.raio * 0.07))
    for p in plano.pecas:
        c.move_to(plano.x, plano.y)
        c.line_to(p.x, p.y)
        _cor(c, cores["borda"])
        c.set_line_width(traco)
        c.stroke()
    _caminho_caixa(c, *plano.pilula, min(plano.larg, plano.alt) / 2)
    _pintar(c, cores["alvo"], cores["borda"], traco)
    alto = sum(t.get_pixel_size()[1] for t in plano.centro)
    tons = [cores["suave"], cores["tinta"]][2 - len(plano.centro) :]
    x, _, w, _ = plano.pilula
    _empilhar(c, plano.centro, (x, plano.y - alto / 2, w, alto), tons)
    for p in plano.pecas:
        _circulo(c, p, plano.raio, traco, cores)
        caixa = p.caixa_texto(plano.raio)
        if p.textos and not plano.bom:  # uma linha pode passar por trás do texto
            c.rectangle(*caixa)
            _cor(c, cores["fundo"])
            c.fill()
        tons = [cores["tinta"], *[cores["suave"]] * (len(p.textos) - 1)]
        if p.fim:
            tons[-1] = cores[p.fim]
        _empilhar(c, p.textos, caixa, tons[: len(p.textos)], p.lugar)


def _circulo(c, p, raio, traco, cores):
    """O círculo de uma máquina ou de um grupo, com o ícone e o sinal de cuidado."""
    grupo = isinstance(p.item, mapa_rede.Grupo)
    cuidado = not p.voce and (any(no.cuidado for no in p.item.nos) if grupo else bool(p.item.cuidado))
    if p.voce:
        dentro, contorno, tinta = cores["botao"], cores["botao"], cores["letra"]
    elif cuidado:
        dentro, contorno, tinta = cores["aviso"], AMARELO, cores["letra_aviso"]
    else:
        dentro, contorno, tinta = cores["campo"], cores["borda"], cores["botao"]
    if p.visto is not None:
        _anel(c, p.x, p.y, raio * ANEL, max(1.5, raio * 0.15), p.visto, cores)
    c.new_path()
    c.arc(p.x, p.y, raio, 0, 2 * math.pi)
    _pintar(c, dentro, contorno, traco)
    if grupo:  # o segundo anel diz que são várias
        c.arc(p.x, p.y, raio * 0.84, 0, 2 * math.pi)
        c.set_line_width(traco * 0.8)
        c.stroke()
    _cor(c, tinta)
    icone(c, p.icone, p.x, p.y, raio * (0.8 if grupo else 1))
    if cuidado:
        _sinal(c, p.x + raio * 0.7, p.y - raio * 0.7, raio * 0.3)


def _anel(c, x, y, fora, largura, parte, cores):
    """Anel cinza com um arco verde, que começa no topo e segue o relógio. fora é o raio de fora."""
    c.save()
    c.set_line_cap(cairo.LINE_CAP_BUTT)
    c.set_line_width(largura)
    escuro = int(cores["fundo"][1:3], 16) < 128
    voltas = (cores["linha"], 1), (VERDE_NO_ESCURO if escuro else VERDE, parte)
    for cor, volta in voltas:
        c.new_path()
        c.arc(x, y, fora - largura / 2, -math.pi / 2, (2 * volta - 0.5) * math.pi)
        _cor(c, cor)
        c.stroke()
    c.restore()


def _sinal(c, x, y, r):
    """Uma bola amarela com "!"."""
    c.new_path()
    c.arc(x, y, r, 0, 2 * math.pi)
    _cor(c, AMARELO)
    c.fill()
    _cor(c, "#ffffff")
    c.set_line_width(r * 0.3)
    c.move_to(x, y - r * 0.5)
    c.line_to(x, y + r * 0.1)
    c.move_to(x, y + r * 0.5)
    c.line_to(x, y + r * 0.5)
    c.stroke()


def _caminho_caixa(c, x, y, w, h, r):
    """Caminho de uma caixa de cantos redondos."""
    c.new_path()
    c.arc(x + w - r, y + r, r, -math.pi / 2, 0)
    c.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
    c.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
    c.arc(x + r, y + r, r, math.pi, 1.5 * math.pi)
    c.close_path()


# ---- Ícones: traços em uma área que vai de -10 a 10 ----


def icone(c, nome, x, y, raio):
    """Desenha um ícone no meio de um círculo, com a cor atual."""
    c.save()
    c.translate(x, y)
    c.scale(raio / 22, raio / 22)
    c.set_line_cap(cairo.LINE_CAP_ROUND)
    c.set_line_join(cairo.LINE_JOIN_ROUND)
    c.set_line_width(max(1.5, 26 / raio))  # em um círculo pequeno, o traço não some
    c.new_path()
    ICONES.get(nome, _duvida)(c)
    c.stroke()
    c.restore()


def _linhas(c, *tracos):
    """Traços: cada um é uma lista de pontos."""
    for (x, y), *resto in tracos:
        c.move_to(x, y)
        for ponto in resto or [(x, y)]:
            c.line_to(*ponto)


def _caixa(c, x, y, w, h, r=1.5):
    """Caixa redonda, sem apagar o que já está no caminho."""
    c.new_sub_path()
    c.arc(x + w - r, y + r, r, -math.pi / 2, 0)
    c.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
    c.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
    c.arc(x + r, y + r, r, math.pi, 1.5 * math.pi)
    c.close_path()


def _bola(c, x, y, r):
    c.new_sub_path()
    c.arc(x, y, r, 0, 2 * math.pi)


def _servidor(c):
    for y in (-10, -3, 4):
        _caixa(c, -8.5, y, 17, 6)
        _linhas(c, [(-5, y + 3)])


def _windows(c):
    _caixa(c, -10, -8.5, 20, 13)
    _linhas(c, [(0, 4.5), (0, 9)], [(-5, 9), (5, 9)])


def _impressora(c):
    _linhas(c, [(-5, -3), (-5, -10), (5, -10), (5, -3)])
    _linhas(c, [(-5, 6), (-9, 6), (-9, -3), (9, -3), (9, 6), (5, 6)])
    _caixa(c, -5, 2, 10, 8, 0.5)


def _roteador(c):
    _caixa(c, -10, 1, 20, 8)
    _linhas(c, [(-6, 1), (-6, -8)], [(6, 1), (6, -8)], [(-5.5, 5)], [(-1.5, 5)])


def _camera(c):
    _bola(c, 0, -1.5, 8)
    _bola(c, 0, -1.5, 3)
    _linhas(c, [(-5.5, 9.5), (5.5, 9.5)])


def _banco(c):
    c.save()
    c.translate(0, -6.5)
    c.scale(1, 0.38)
    _bola(c, 0, 0, 8)
    c.restore()
    _linhas(c, [(-8, -6.5), (-8, 6.5)], [(8, -6.5), (8, 6.5)])
    for y in (0, 6.5):
        c.move_to(-8, y)
        c.curve_to(-8, y + 4, 8, y + 4, 8, y)


def _telefone(c):
    c.move_to(-10, -2)
    c.curve_to(-10, -11, 10, -11, 10, -2)
    c.line_to(5, -1)
    c.line_to(4.5, -4)
    c.line_to(-4.5, -4)
    c.line_to(-5, -1)
    c.close_path()
    _linhas(c, [(-4, -1), (-8, 9), (8, 9), (4, -1)])
    _bola(c, 0, 4, 2)


def _celular(c):
    _caixa(c, -5.5, -10, 11, 20, 2)
    _linhas(c, [(-1, 6.5), (1, 6.5)])


def _duvida(c):
    c.arc(0, -4.5, 4.5, math.pi, 2.35 * math.pi)
    c.curve_to(1, 0.5, 0, 1, 0, 3.5)
    _linhas(c, [(0, 8.5)])


def _voce(c):
    _caixa(c, -10, -7.5, 20, 15, 1)
    _linhas(c, [(-6, -3.5), (-2.5, 0), (-6, 3.5)], [(0, 4), (5, 4)])


ICONES = {
    "servidor": _servidor,
    "windows": _windows,
    "impressora": _impressora,
    "roteador": _roteador,
    "camera": _camera,
    "banco": _banco,
    "telefone": _telefone,
    "celular": _celular,
    "duvida": _duvida,
    "voce": _voce,
}
