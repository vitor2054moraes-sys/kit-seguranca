"""O banco do exemplo `exemplos/banco_protegido.py`: o arquivo cru não entrega dado pessoal, e a busca funciona mesmo assim.

O cofre é o de verdade: DPAPI no Windows; AES-GCM fora dele (onde a CI instala a `cryptography`).
"""
import base64
import runpy
import sqlite3
import sys
from pathlib import Path

import pytest

from kit_seguranca import cofre, senhas

EXEMPLO = runpy.run_path(str(Path(__file__).resolve().parent.parent / "exemplos" / "banco_protegido.py"))
Clientes, Chaves = EXEMPLO["Clientes"], EXEMPLO["Chaves"]
chaves_do_arquivo, procurar_em_claro = EXEMPLO["chaves_do_arquivo"], EXEMPLO["procurar_em_claro"]

MARIA = ("Maria Exemplo da Silva", "Maria.Exemplo@example.com", "529.982.247-25", "girassol azul no telhado")
JOAO = ("João Exemplo Souza", "joao.exemplo@example.org", "111.444.777-35", "chuva fina na janela")


@pytest.fixture
def meu_cofre(monkeypatch):
    if sys.platform != "win32":
        pytest.importorskip("cryptography")
        monkeypatch.setenv("KIT_CHAVE_MESTRA", cofre.nova_chave_mestra())
    return cofre.padrao_do_sistema(dado_associado=b"teste-banco/v1")


@pytest.fixture
def pasta(tmp_path):
    p = tmp_path / "dados"
    p.mkdir()
    return p


def _clientes(pasta, meu_cofre, chaves=None):
    chaves = chaves or chaves_do_arquivo(pasta / "chaves.cifradas", meu_cofre)
    return Clientes(pasta / "clientes.db", meu_cofre, chaves, senhas.Senhas(senhas.Parametros(n=2 ** 14)),
                    ancora=pasta / "auditoria.ancora")


def test_o_arquivo_cru_nao_tem_nenhum_dado_pessoal(pasta, meu_cofre):
    clientes = _clientes(pasta, meu_cofre)
    _, segredo_maria = clientes.cadastrar(*MARIA)
    _, segredo_joao = clientes.cadastrar(*JOAO)
    clientes.entrar(MARIA[1], MARIA[3])
    clientes.entrar("ninguem@example.com", "senha errada qualquer")

    nome, email, cpf, senha = MARIA
    procurados = [nome, "Maria Exemplo", email, email.lower(), "maria.exemplo", cpf, "52998224725", senha,
                  segredo_maria, *JOAO, "11144477735", segredo_joao]
    assert procurar_em_claro(pasta, procurados) == []
    # controle positivo no MESMO arquivo: a varredura lê as linhas de verdade (não um arquivo vazio ou velho)
    assert procurar_em_claro(pasta, ["•••.•••.•••-25", "•••.•••.•••-35", "cliente.cadastrado"]) == \
        ["•••.•••.•••-25", "•••.•••.•••-35", "cliente.cadastrado"]
    # as chaves também não estão no banco (estão cifradas, no arquivo à parte)
    chaves = chaves_do_arquivo(pasta / "chaves.cifradas", meu_cofre)
    crus = (pasta / "clientes.db").read_bytes()
    assert chaves.indice.hex().encode() not in crus and chaves.auditoria not in crus
    assert clientes.trilha.verificar()["ok"]


def test_controle_negativo_a_varredura_acha_o_que_esta_em_claro(pasta):
    """Sem este controle, "não achou nada" poderia ser defeito da varredura, e não proteção do banco."""
    c = sqlite3.connect(pasta / "em_claro.db")
    c.execute("CREATE TABLE t (nome TEXT, cpf TEXT, email TEXT, senha TEXT)")
    c.execute("INSERT INTO t VALUES (?, ?, ?, ?)",
              ("Maria Exemplo da Silva", "529.982.247-25",
               "x:" + base64.b64encode(b"ab" + b"maria.exemplo@example.com").decode(),    # base64 desalinhado
               b"girassol azul no telhado".hex()))
    c.commit()
    c.close()
    assert procurar_em_claro(pasta, ["Maria Exemplo da Silva", "529.982.247-25", "maria.exemplo@example.com",
                                     "girassol azul no telhado", "outra coisa"]) == \
        ["Maria Exemplo da Silva", "529.982.247-25", "maria.exemplo@example.com", "girassol azul no telhado"]


def test_cofre_que_so_codifica_e_pego(pasta):
    """Um "cofre" que não cifra (o valor só passa para base64) tem que reprovar na varredura."""
    class SoCodifica:
        nome = "falso"

        def proteger(self, dados, contexto=b""):
            return dados

        def abrir(self, dados, contexto=b""):
            return dados

    falso = cofre.Roteador([SoCodifica()], padrao="falso")
    clientes = Clientes(pasta / "clientes.db", falso, chaves_do_arquivo(pasta / "chaves.cifradas", falso),
                        senhas.Senhas(senhas.Parametros(n=2 ** 14)))
    _, segredo = clientes.cadastrar(*MARIA)
    assert procurar_em_claro(pasta, [MARIA[0], "maria.exemplo@example.com", "52998224725", segredo]) == \
        [MARIA[0], "maria.exemplo@example.com", "52998224725", segredo]
    assert procurar_em_claro(pasta, [MARIA[3]]) == []                  # a senha nunca: é hash scrypt, não cifra


def test_busca_por_email_e_cpf_em_qualquer_formato(pasta, meu_cofre):
    clientes = _clientes(pasta, meu_cofre)
    id_maria, _ = clientes.cadastrar(*MARIA)
    clientes.cadastrar(*JOAO)
    esperado = {"id": id_maria, "nome": "Maria Exemplo da Silva", "email": "maria.exemplo@example.com",
                "cpf": "•••.•••.•••-25"}
    assert clientes.buscar_por_email("  MARIA.exemplo@Example.com ") == esperado
    assert clientes.buscar_por_cpf("52998224725") == esperado
    assert clientes.buscar_por_cpf("529 982 247 25") == esperado
    assert clientes.buscar_por_email("outra@example.com") is None


def test_repetido_e_barrado_pelo_indice_sem_o_banco_saber_o_valor(pasta, meu_cofre):
    clientes = _clientes(pasta, meu_cofre)
    clientes.cadastrar(*MARIA)
    with pytest.raises(ValueError, match="já existe"):
        clientes.cadastrar("Outra Pessoa", "MARIA.EXEMPLO@example.com", "111.444.777-35", "cadeira verde no quintal")
    with pytest.raises(ValueError, match="já existe"):
        clientes.cadastrar("Outra Pessoa", "outra@example.com", "52998224725", "cadeira verde no quintal")


def test_politica_de_senha_vale_no_cadastro(pasta, meu_cofre):
    clientes = _clientes(pasta, meu_cofre)
    with pytest.raises(ValueError, match="12"):
        clientes.cadastrar("Maria Exemplo", "maria@example.com", "529.982.247-25", "curta")
    with pytest.raises(ValueError, match="11 dígitos"):
        clientes.cadastrar("Maria Exemplo", "maria@example.com", "529.982", "girassol azul no telhado")


def test_login_e_auditoria_sem_dado_pessoal(pasta, meu_cofre):
    clientes = _clientes(pasta, meu_cofre)
    id_, _ = clientes.cadastrar(*MARIA)
    assert clientes.entrar("maria.exemplo@EXAMPLE.com", MARIA[3]) == id_
    assert clientes.entrar(MARIA[1], "senha errada qualquer") is None
    assert clientes.entrar("ninguem@example.com", MARIA[3]) is None
    acoes = [(r.ator, r.acao) for r in clientes.trilha.armazem.todos()]
    assert acoes == [("sistema", "cliente.cadastrado"), (f"cliente:{id_}", "login.ok"),
                     ("anonimo", "login.falhou"), ("anonimo", "login.falhou")]
    assert clientes.trilha.verificar()["ok"]


def test_sem_a_chave_do_indice_o_banco_nao_acha_ninguem(pasta, meu_cofre):
    """Quem tem o banco mas outra chave (ou nenhuma) não consegue usar o índice para testar e-mails e CPFs."""
    _clientes(pasta, meu_cofre).cadastrar(*MARIA)
    certa = chaves_do_arquivo(pasta / "chaves.cifradas", meu_cofre)
    outra = Chaves(bytes(32), certa.auditoria)
    intruso = Clientes(pasta / "clientes.db", meu_cofre, outra, senhas.Senhas(senhas.Parametros(n=2 ** 14)))
    assert intruso.buscar_por_cpf(MARIA[2]) is None and intruso.buscar_por_email(MARIA[1]) is None


# ------------------------------------------------------------------ quem pode ESCREVER no banco (mas não tem as chaves)
def _trocar_entre_linhas(pasta, coluna, id_a, id_b):
    c = sqlite3.connect(pasta / "clientes.db")
    a, b = (c.execute(f"SELECT {coluna} FROM clientes WHERE id = ?", (i,)).fetchone()[0] for i in (id_a, id_b))
    c.execute(f"UPDATE clientes SET {coluna} = 'troca:' || id WHERE id IN (?, ?)", (id_a, id_b))  # p/ o UNIQUE
    c.execute(f"UPDATE clientes SET {coluna} = ? WHERE id = ?", (b, id_a))
    c.execute(f"UPDATE clientes SET {coluna} = ? WHERE id = ?", (a, id_b))
    c.commit()
    c.close()


@pytest.mark.parametrize("coluna", ["nome_cifrado", "email_cifrado"])
def test_cifrado_copiado_para_outra_linha_nao_abre(pasta, meu_cofre, coluna):
    """Cada valor é cifrado com o contexto "clientes/<id>/<coluna>": na linha de outro cliente, não abre."""
    clientes = _clientes(pasta, meu_cofre)
    id_maria, _ = clientes.cadastrar(*MARIA)
    id_joao, _ = clientes.cadastrar(*JOAO)
    _trocar_entre_linhas(pasta, coluna, id_maria, id_joao)
    with pytest.raises(cofre.DadoRecusado):
        clientes.buscar_por_email(MARIA[1])


def test_indice_trocado_de_linha_e_pego_pela_conferencia_cruzada(pasta, meu_cofre):
    """O índice não é cifrado (é ele que se busca). Trocado entre duas linhas, a busca acharia o cliente errado; o
    e-mail aberto não confere com o índice e a busca recusa."""
    clientes = _clientes(pasta, meu_cofre)
    id_maria, _ = clientes.cadastrar(*MARIA)
    id_joao, _ = clientes.cadastrar(*JOAO)
    _trocar_entre_linhas(pasta, "email_indice", id_maria, id_joao)
    with pytest.raises(cofre.DadoRecusado, match="não confere"):
        clientes.buscar_por_email(MARIA[1])


def test_quem_escreve_no_banco_nao_planta_a_propria_senha(pasta, meu_cofre):
    """Calcular um scrypt não pede chave. Se o hash fosse gravado sem cifra, bastaria escrever na linha da vítima o
    hash de uma senha conhecida. Cifrado e amarrado à linha, nem o hash calculado nem o de outra linha abrem."""
    clientes = _clientes(pasta, meu_cofre)
    id_maria, _ = clientes.cadastrar(*MARIA)
    id_joao, _ = clientes.cadastrar(*JOAO)
    s = senhas.Senhas(senhas.Parametros(n=2 ** 14))
    c = sqlite3.connect(pasta / "clientes.db")
    c.execute("UPDATE clientes SET senha_hash_cifrado = ? WHERE id = ?", (s.gerar_hash("senha do invasor 123"), id_maria))
    c.commit()
    c.close()
    with pytest.raises(ValueError):                              # nem formato de cofre tem
        clientes.entrar(MARIA[1], "senha do invasor 123")
    for falsificado in (meu_cofre.proteger_texto(s.gerar_hash("senha do invasor 123")),      # cifrado sem o contexto
                        f"{meu_cofre.padrao}:" + base64.b64encode(s.gerar_hash("senha do invasor 123").encode()).decode()):
        c = sqlite3.connect(pasta / "clientes.db")
        c.execute("UPDATE clientes SET senha_hash_cifrado = ? WHERE id = ?", (falsificado, id_maria))
        c.commit()
        c.close()
        with pytest.raises(ValueError):
            clientes.entrar(MARIA[1], "senha do invasor 123")
    _trocar_entre_linhas(pasta, "senha_hash_cifrado", id_maria, id_joao)        # o hash do João na linha da Maria
    with pytest.raises(cofre.DadoRecusado):
        clientes.entrar(MARIA[1], JOAO[3])


def test_as_chaves_ficam_cifradas_e_sao_reaproveitadas(pasta, meu_cofre):
    primeira = chaves_do_arquivo(pasta / "chaves.cifradas", meu_cofre)
    texto = (pasta / "chaves.cifradas").read_text(encoding="ascii")
    assert meu_cofre.protegido(texto) and primeira.indice.hex() not in texto
    assert chaves_do_arquivo(pasta / "chaves.cifradas", meu_cofre) == primeira
