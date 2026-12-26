"""Parte do balão que acompanha uma investigação e salva o relatório."""

import subprocess
import threading
import time

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402

import falhas  # noqa: E402
import relatorio_arquivo  # noqa: E402
import reteste  # noqa: E402
from estilo import botao, classes, pilha, rotulo  # noqa: E402
from investigacao import Investigacao, achados, descartados, sem_consulta  # noqa: E402
from scan_salvo import FalhaArquivo  # noqa: E402

ESPERA_NVD = 6.5  # segundos: o NVD aceita 5 consultas a cada 30
FORMATOS = (
    (".pdf", "Documento (.pdf)", "Pronto para entregar ou imprimir."),
    (".html", "Página (.html)", "Abre no navegador, com os links clicáveis."),
    (".md", "Texto (.md)", "Bom para editar ou guardar no GitHub."),
)


class PainelInvestigacao:
    """Métodos da investigação usados pela classe Balao.

    O balão cria antes self.faixa, que fica acima da resposta, e self.investigacao, que começa como None.
    """

    def mostrar_faixa(self, sim=True):
        """Faixa com o nome da investigação e quantos itens já entraram."""
        for w in self.faixa.get_children():
            self.faixa.remove(w)
        inv = self.investigacao
        if inv and sim:
            n = len(inv.itens)
            texto = rotulo(f"{inv.nome}: {n} ite{'m' if n == 1 else 'ns'}")
            self.faixa.pack_start(texto, True, True, 0)
            self.faixa.pack_end(botao("Ver", lambda *_: self.ver_investigacao(), "link"), False, False, 0)
            texto.show()
            self.faixa.get_children()[-1].show_all()
        self.faixa.set_visible(bool(inv and sim))
        self.mudou()

    def _tela(self, titulo):
        """Limpa o balão para uma tela da investigação, que não precisa da faixa."""
        self.limpar()
        self.mostrar_faixa(False)
        self.mostrar_campo(False)
        self.por(rotulo(titulo, "resumo"))

    def _botoes(self, *pecas, onde=None):
        """Linha de botões. Cada peça é (texto, ação, classes…)."""
        linha = Gtk.Box(spacing=8)
        for texto, acao, *nomes in pecas:
            linha.pack_start(botao(texto, lambda b, acao=acao: acao(), *nomes), False, False, 0)
        return self.por(linha, onde)

    def comecar_investigacao(self):
        """Pede o nome, o alvo e quem autorizou. Se já houver uma aberta, mostra essa."""
        if self.investigacao:
            return self.ver_investigacao()
        self._tela("Começar investigação")
        campos = []
        for nome, exemplo in (
            ("Nome", "Laboratório da aula 5"),
            ("Alvo (opcional)", "192.168.56.101"),
            ("Quem autorizou (opcional)", "Professor, laboratório próprio"),
            ("Responsável (opcional)", "Seu nome"),
        ):
            grupo = self.por(pilha(3))
            self.por(rotulo(nome, "suave"), grupo)
            campo = Gtk.Entry(placeholder_text=exemplo, width_chars=8, max_length=120)
            campo.get_accessible().set_name(nome)
            campo.connect("activate", lambda *_: comecar())
            campos.append(self.por(campo, grupo))

        def comecar():
            self.investigacao = Investigacao(*(c.get_text() for c in campos))
            self.ver_investigacao()

        self._botoes(("Começar", comecar, "forte"), ("Cancelar", self.boas_vindas, "link"))
        self.por(rotulo("Tudo fica só na memória até você salvar.", "suave"))
        caixa = self.caixa("Já tem um relatório?", "Veja o que ainda aparece depois das correções.")
        self._botoes(("Conferir de novo", self.escolher_relatorio, "forte"), onde=caixa)
        campos[0].grab_focus()

    def escolher_relatorio(self):
        """Pergunta qual relatório salvo conferir."""
        janela = Gtk.FileChooserNative.new(
            "Escolher relatório salvo", self, Gtk.FileChooserAction.OPEN, "Abrir", "Cancelar"
        )
        janela.set_current_folder(GLib.get_home_dir())
        filtro = Gtk.FileFilter()
        filtro.set_name("Relatórios do Reconta")
        for formato, *_ in FORMATOS:
            filtro.add_pattern(f"*{formato}")
        janela.add_filter(filtro)
        if janela.run() == Gtk.ResponseType.ACCEPT:
            self.abrir_relatorio(janela.get_filename())
        janela.destroy()

    def parece_relatorio(self, caminho):
        """Pergunta antes de conferir: a página de um site pode imitar um relatório e sugerir comandos."""
        self._tela("Este arquivo parece um relatório")
        texto = "Só confira se foi você ou alguém de confiança que salvou. Ele sugere comandos para rodar."
        self.caixa("De onde ele veio?", texto, "aviso")
        self._botoes(
            ("Conferir de novo", lambda: self.abrir_relatorio(caminho), "forte"),
            ("Voltar", self.boas_vindas, "link"),
        )

    def abrir_relatorio(self, caminho):
        """Começa a conferência, ou conta por que o relatório não pôde ser lido."""
        if self.investigacao:
            return self.encerrar(lambda: self.abrir_relatorio(caminho))
        try:
            self.investigacao = reteste.comecar(reteste.ler(caminho))
        except FalhaArquivo as e:
            self._tela("Não consegui conferir")
            self.caixa("O relatório não abriu", str(e), "aviso")
            self._botoes(
                ("Escolher outro", self.escolher_relatorio, "forte"), ("Voltar", self.boas_vindas, "link")
            )
            return
        self.ver_investigacao()

    def guardar_no_relatorio(self, item, onde=None):
        """Mostra que a explicação entrou, com a opção de tirar ou anotar."""
        if not item:
            return
        inv, area = self.investigacao, self.por(pilha(0), onde)
        self.mostrar_faixa()
        texto = f"É o item {inv.itens.index(item) + 1}."
        if inv.anterior:
            texto += f"\nDo relatório anterior: {reteste.frase(inv)}."
        caixa = self.caixa("Está no relatório", texto, "ok", area)

        def tirar():
            if item in inv.itens:
                inv.tirar(item)
            area.remove(caixa)
            self.por(rotulo("Tirei este resultado do relatório.", "suave"), area)
            self.mostrar_faixa()

        self._botoes(
            ("Tirar", tirar),
            ("Editar nota" if item.nota else "Escrever nota", lambda: self._editar_nota(item, caixa)),
            onde=caixa,
        )

    def _editar_nota(self, item, onde, depois=None):
        """Campo para a nota, no lugar dos botões."""
        onde.remove(onde.get_children()[-1])
        campo = Gtk.Entry(
            text=item.nota, placeholder_text="Escreva a sua nota", width_chars=8, max_length=500
        )
        campo.get_accessible().set_name("Nota")

        def guardar():
            self.investigacao.anotar(item, campo.get_text())
            if depois:
                return depois()
            for w in (campo, linha):
                onde.remove(w)
            self.por(rotulo(f"Nota: {item.nota}" if item.nota else "Sem nota.", "suave"), onde)

        campo.connect("activate", lambda *_: guardar())
        self.por(campo, onde)
        linha = self._botoes(("Guardar nota", guardar, "forte"), onde=onde)
        campo.grab_focus()

    def ver_investigacao(self):
        """Lista dos itens, com nota e opção de tirar."""
        inv = self.investigacao
        self._tela(inv.nome)
        if inv.anterior:
            self._conferencia(inv)
        elif not inv.itens:
            self.por(rotulo("Selecione o resultado de um comando e clique no ícone. Ele entra aqui sozinho."))
            self.por(rotulo("Comando que ainda não foi rodado não entra.", "suave"))
        if inv.itens:
            situacao = "salvo" if inv.salvo else "ainda não salvo"
            n = f"{len(inv.itens)} ite{'m' if len(inv.itens) == 1 else 'ns'}"
            self.por(rotulo(f"Começou às {inv.inicio:%H:%M}. {n}, {situacao}.", "suave"))
            if n := len(achados(inv)):
                texto = f"Ver {n} achados" if n > 1 else "Ver 1 achado"
                self._botoes((texto, self.ver_achados, "forte"))
            elif descartados(inv):
                self._botoes(("Ver os achados", self.ver_achados))
        for item in inv.itens:
            self._linha_item(item)
        botoes = [("Salvar relatório", self.escolher_formato, "forte")] if inv.itens else []
        self._botoes(*botoes, ("Encerrar", self.encerrar))

    def _conferencia(self, inv):
        """O que falta conferir, com o comando de cada um, e o que já foi conferido."""
        self.por(rotulo(f"Relatório de {inv.anterior.data}: {reteste.frase(inv)}."))
        faltam = reteste.por_comando(inv)
        if faltam:
            texto = "Rode cada comando, selecione tudo, inclusive a linha do comando, e clique no ícone."
            self.por(rotulo(texto, "suave"))
            self.por(rotulo("Leia cada comando antes de rodar: ele veio do arquivo.", "suave"))
        for comando, pontos in faltam.items():
            c = self._pontos("Falta conferir", pontos)
            if not comando:
                self.por(rotulo("O comando não foi guardado. Rode o mesmo de antes.", "suave"), c)
            elif pontos[0].da_para_copiar and "[escondido]" not in comando:
                self.comando(c, comando)
            else:
                self.por(rotulo(comando, "mono"), c)
        for situacao, classe in ((reteste.AINDA, "aviso"), (reteste.SUMIU, "ok")):
            pontos = [p for grupo in reteste.por_comando(inv, situacao).values() for p in grupo]
            if pontos:
                self._pontos(situacao, pontos, classe)
        if any(s == reteste.SUMIU for _, s in reteste.conferir(inv)):
            self.por(rotulo("Não aparecer mais não prova que a correção está completa.", "suave"))

    def _pontos(self, titulo, pontos, classe=None):
        """Caixa com os achados. Se forem todos da mesma máquina, ela só aparece no título."""
        maquinas = {p.maquina for p in pontos}
        if len(maquinas) == 1:
            titulo += f" em {pontos[0].maquina}"
        linhas = [p.nome if len(maquinas) == 1 else f"{p.nome} ({p.maquina})" for p in pontos]
        return self.caixa(titulo, "\n".join(linhas), classe)

    def _linha_item(self, item):
        inv, area = self.investigacao, self.por(pilha(3))
        self.por(Gtk.Separator(), area)
        linha = Gtk.Box(spacing=8)
        linha.pack_start(classes(Gtk.Label(label=f"{item.hora:%H:%M}"), "suave"), False, False, 0)
        linha.pack_start(rotulo(item.titulo, "nome"), True, True, 0)
        fora = botao("✕", lambda *_: (inv.tirar(item), self.ver_investigacao()), "link")
        fora.set_tooltip_text("Tirar do relatório")
        fora.get_accessible().set_name(f"Tirar {item.titulo}")
        linha.pack_end(fora, False, False, 0)
        self.por(linha, area)
        if item.detalhe:
            self.por(rotulo(item.detalhe, "suave"), area)
        if item.nota:
            self.por(rotulo(f"Nota: {item.nota}"), area)
        nome = "Editar nota" if item.nota else "Escrever nota"
        self._botoes((nome, lambda: self._editar_nota(item, area, self.ver_investigacao), "link"), onde=area)

    def escolher_formato(self):
        """Pergunta o formato e depois o lugar."""
        self._tela("Salvar relatório")
        self._avisar_sem_consulta()
        for formato, nome, texto in FORMATOS:
            caixa = self.caixa(nome, texto)
            self._botoes(
                ("Escolher onde salvar", lambda f=formato: self._escolher_lugar(f), "forte"), onde=caixa
            )
        escondidos = sum(item.escondeu for item in self.investigacao.itens)
        aviso = "Confira nomes de pessoas e dados do cliente antes de enviar a alguém."
        if escondidos:
            aviso = f"Escondi senhas ou chaves em {escondidos} ite{'m' if escondidos == 1 else 'ns'}. {aviso}"
        self.caixa("Antes de enviar", aviso, "aviso")
        self._botoes(("Voltar", self.ver_investigacao, "link"))

    def _avisar_sem_consulta(self):
        """Uma falha grave não pode sair do relatório só porque ninguém clicou em consultar."""
        faltam = sem_consulta(self.investigacao)
        if not faltam:
            return
        nomes = [f"{v['nome']} {v['versao']}" for v in faltam]
        mais = f" e mais {len(nomes) - 4}" if len(nomes) > 4 else ""
        n = f"{len(nomes)} programa{'s' if len(nomes) > 1 else ''}"
        texto = f"{', '.join(nomes[:4])}{mais}. Sem isso, uma falha grave pode sair só como informativa."
        area = self.caixa(f"Falhas não consultadas em {n}", texto, "aviso")
        self.por(rotulo("A consulta envia ao NVD só o nome e a versão de cada programa.", "suave"), area)
        b = botao("Consultar agora", lambda b: self._consultar_todas(b, area, faltam), "forte")
        b.set_halign(Gtk.Align.START)
        self.por(b, area)

    def _consultar_todas(self, b, area, faltam):
        """Consulta um programa de cada vez, no ritmo que o NVD aceita. Trocar de tela interrompe."""
        b.set_sensitive(False)
        vez = self.vez

        def contar(i):
            if vez == self.vez:
                b.set_label(f"Consultando {i} de {len(faltam)}…")
            return False

        def trabalho():
            erros = []
            for i, v in enumerate(faltam, 1):
                if vez != self.vez:
                    return
                GLib.idle_add(contar, i)
                if i > 1 and len(faltam) > 4:
                    time.sleep(ESPERA_NVD)
                try:
                    falhas.consultar(v["cpe"], v["versao"])
                except falhas.FalhaConsulta as e:
                    erros.append(str(e))
                except Exception as e:  # nunca deixar o botão travado
                    erros.append(f"Erro inesperado na consulta: {type(e).__name__}")
            GLib.idle_add(pronto, erros)

        def pronto(erros):
            if vez == self.vez:
                self.escolher_formato()
                if not erros:
                    n = len(achados(self.investigacao))
                    texto = f"O relatório tem {n} achado{'' if n == 1 else 's'}, já com as falhas."
                    self.caixa("Consulta terminada", texto, "ok")
                if erros:
                    self.caixa("Nem tudo foi consultado", "\n".join(dict.fromkeys(erros)), "aviso")
            return False

        threading.Thread(target=trabalho, daemon=True).start()

    def _escolher_lugar(self, formato):
        janela = Gtk.FileChooserNative.new(
            "Salvar relatório", self, Gtk.FileChooserAction.SAVE, "Salvar", "Cancelar"
        )
        janela.set_current_folder(GLib.get_home_dir())
        janela.set_current_name(relatorio_arquivo.nome_sugerido(self.investigacao, formato))
        janela.set_do_overwrite_confirmation(True)
        if janela.run() == Gtk.ResponseType.ACCEPT:
            self.salvar_relatorio(janela.get_filename(), formato)
        janela.destroy()

    def salvar_relatorio(self, caminho, formato):
        """Grava e mostra onde ficou, ou conta por que não deu."""
        try:
            caminho = relatorio_arquivo.salvar(self.investigacao, caminho, formato)
        except OSError:
            self._tela("Não consegui salvar")
            texto = "Escolha outra pasta. Confira também se você pode gravar nela e se há espaço no disco."
            self.caixa("O relatório continua na memória", texto, "aviso")
            self._botoes(("Tentar de novo", self.escolher_formato, "forte"))
            return
        self._tela("Relatório salvo")
        self.por(rotulo(caminho, "mono"))
        self.por(rotulo("Só o seu usuário pode abrir o arquivo. Se continuar a investigação, salve de novo."))
        self.por(rotulo("Depois das correções, abra este arquivo em Conferir de novo.", "suave"))

        def abrir():
            subprocess.Popen(["xdg-open", caminho], stderr=subprocess.DEVNULL)

        self._botoes(
            ("Abrir", abrir, "forte"), ("Continuar", self.ver_investigacao), ("Encerrar", self.encerrar)
        )

    def encerrar(self, depois=None):
        """Termina a investigação. Se houver algo não salvo, avisa antes. depois() roda no fim."""
        inv = self.investigacao

        def terminar():
            self.investigacao = None
            self.boas_vindas()
            if depois:
                depois()

        if not inv or inv.salvo or not inv.itens:
            return terminar()
        self._tela("O relatório ainda não foi salvo")
        n = len(inv.itens)
        somem = "o item some" if n == 1 else f"os {n} itens somem"
        self.caixa(f"Se encerrar agora, {somem}", "O Reconta não guarda cópia.", "aviso")
        self._botoes(("Salvar relatório", self.escolher_formato, "forte"), ("Encerrar sem salvar", terminar))
        self._botoes(("Voltar para a investigação", self.ver_investigacao, "link"))
