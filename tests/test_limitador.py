"""Limitador de tentativas: as esperas, quem fica trancado (e quem não), a corrida e o que fica gravado."""
import secrets
import sys
import threading
from pathlib import Path

import pytest

from kit_seguranca import limitador as li
from kit_seguranca.limitador import DIA, HORA, MINUTO, Janela, MuitasTentativas, Progressiva

CHAVE = secrets.token_bytes(32)


class Relogio:
    def __init__(self, t: float = 1_800_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t

    def anda(self, segundos: float) -> None:
        self.t += segundos


@pytest.fixture(params=["memoria", "sqlite"])
def armazem(request, tmp_path):
    if request.param == "nunca_apaga":
        return ArmazemQueNuncaApaga()
    return li.ArmazemMemoria() if request.param == "memoria" else li.ArmazemSqlite(tmp_path / "tentativas.db")


def _lim(armazem, regras=li.PADRAO_LOGIN, relogio=None, escopo="login"):
    return li.Limitador(CHAVE, armazem, regras, escopo=escopo, relogio=relogio or Relogio())


def _passou(lim, **valores) -> bool:
    try:
        lim.tentativa(**valores)
        return True
    except MuitasTentativas:
        return False


def _ataque_insistente(lim, relogio, dias, **valores) -> list[float]:
    """Quem ataca tenta de novo assim que a espera acaba. Devolve os instantes (em horas) das tentativas que valeram."""
    inicio, valeram = relogio.t, []
    while relogio.t - inicio < dias * DIA:
        try:
            lim.tentativa(**valores)
            valeram.append((relogio.t - inicio) / HORA)
        except MuitasTentativas as e:
            relogio.anda(e.espere)
    return valeram


# ------------------------------------------------------------------ progressiva
def test_cinco_tentativas_e_depois_a_espera_dobra(armazem):
    r = Relogio()
    lim = _lim(armazem, (Progressiva(("conta",), maximo=5),), r)
    for _ in range(5):
        lim.tentativa(conta="maria@example.com")
    for espera in (15 * MINUTO, 30 * MINUTO, HORA, 2 * HORA):
        with pytest.raises(MuitasTentativas) as e:
            lim.tentativa(conta="maria@example.com")
        assert e.value.espere == espera and e.value.regra == "conta"
        r.anda(espera)
        lim.tentativa(conta="maria@example.com")             # acabou a espera: vale uma, e a próxima espera dobra


def test_um_endereco_consegue_11_senhas_no_primeiro_dia_e_uma_por_dia_depois(armazem):
    r = Relogio()
    lim = _lim(armazem, relogio=r)
    valeram = _ataque_insistente(lim, r, 30, conta="maria@example.com", endereco="203.0.113.7")
    assert len([h for h in valeram if h < 24]) == 11                         # 5 de cara, depois 15 min, 30 min… 16 h
    depois = [h for h in valeram if h >= 24]
    assert all(b - a == 24 for a, b in zip(depois, depois[1:]))             # no teto: uma por dia
    assert len(valeram) == 40


def test_segundo_fator_um_ano_de_chutes_sao_380(armazem):
    r = Relogio()
    lim = _lim(armazem, li.PADRAO_SEGUNDO_FATOR, r, escopo="2fa")
    valeram = _ataque_insistente(lim, r, 365, conta="usuario-1")
    assert len(valeram) == 380
    assert len(valeram) * 3 / 1_000_000 < 0.0012                             # chance de acertar em um ano: < 0,12%


def test_recusada_nao_conta_e_nao_estica_a_espera(armazem):
    r = Relogio()
    lim = _lim(armazem, (Progressiva(("conta",), maximo=2),), r)
    lim.tentativa(conta="a")
    lim.tentativa(conta="a")
    for _ in range(50):                                                       # martelando durante a espera
        assert not _passou(lim, conta="a")
        r.anda(1)
    r.anda(15 * MINUTO - 50)
    lim.tentativa(conta="a")
    with pytest.raises(MuitasTentativas) as e:
        lim.tentativa(conta="a")
    assert e.value.espere == 30 * MINUTO                                      # a 3ª falha: 30 min, não mais


def test_acerto_zera_a_progressiva(armazem):
    r = Relogio()
    lim = _lim(armazem, (Progressiva(("conta",), maximo=3),), r)
    for _ in range(3):
        lim.tentativa(conta="a")
    lim.acertou(conta="a")
    for _ in range(3):
        lim.tentativa(conta="a")                                              # três de novo, sem espera


class ArmazemQueNuncaApaga:
    """Um armazém de terceiros mínimo, que ignora `vence_em`: a lógica não pode depender da faxina."""

    def __init__(self):
        self.dados, self.trava = {}, threading.Lock()

    def atualizar(self, chaves, agora, mudar):
        with self.trava:
            for k, novo in mudar({k: self.dados[k] for k in chaves if k in self.dados}).items():
                self.dados.pop(k, None) if novo is None else self.dados.__setitem__(k, novo[0])


@pytest.mark.parametrize("armazem", ["memoria", "sqlite", "nunca_apaga"], indirect=True)
def test_esquece_depois_de_tempo_sem_tentativa(armazem):
    r = Relogio()
    regra = Progressiva(("conta",), maximo=3)
    lim = _lim(armazem, (regra,), r)
    for _ in range(3):
        lim.tentativa(conta="a")
    r.anda(regra.esquece + 1)
    for _ in range(3):
        lim.tentativa(conta="a")
    assert not _passou(lim, conta="a")
    assert regra.espera(10 ** 6) == regra.teto                                # muitas falhas: sem estouro, no teto


# ------------------------------------------------------------------ quem fica trancado e quem não
def test_a_dona_da_conta_entra_de_outro_lugar(armazem):
    lim = _lim(armazem)
    atacante = dict(conta="maria@example.com", endereco="203.0.113.7")
    for _ in range(5):
        lim.tentativa(**atacante)
    assert not _passou(lim, **atacante)
    dona = dict(conta="maria@example.com", endereco="198.51.100.20")
    assert _passou(lim, **dona)
    lim.acertou(**dona)
    assert not _passou(lim, **atacante)                                       # o acerto dela não solta o atacante


def test_um_atacante_sozinho_nunca_tranca_a_dona(armazem):
    r = Relogio()
    lim = _lim(armazem, relogio=r)
    _ataque_insistente(lim, r, 365, conta="maria@example.com", endereco="203.0.113.7")    # um ano insistindo
    assert _passou(lim, conta="maria@example.com", endereco="198.51.100.20")


def test_ataque_distribuido_poe_a_conta_em_espera_o_limite_honesto(armazem):
    lim = _lim(armazem)
    for i in range(100):                                                      # 100 endereços, 1 tentativa cada
        lim.tentativa(conta="maria@example.com", endereco=f"10.0.{i}.1")
    with pytest.raises(MuitasTentativas) as e:
        lim.tentativa(conta="maria@example.com", endereco="203.0.113.99")
    assert e.value.regra == "conta" and e.value.quando == "24 h"
    # o preço de qualquer bloqueio por conta: a dona também espera (a saída é redefinir a senha → acertou)
    assert not _passou(lim, conta="maria@example.com", endereco="198.51.100.20")
    lim.acertou(conta="maria@example.com", endereco="198.51.100.20")
    assert _passou(lim, conta="maria@example.com", endereco="198.51.100.20")


def test_um_endereco_testando_muitas_contas(armazem):
    lim = _lim(armazem)
    for i in range(100):
        lim.tentativa(conta=f"pessoa{i}@example.com", endereco="203.0.113.7")
    with pytest.raises(MuitasTentativas) as e:
        lim.tentativa(conta="outra@example.com", endereco="203.0.113.7")
    assert e.value.regra == "endereco" and e.value.espere == 10 * MINUTO
    assert _passou(lim, conta="outra@example.com", endereco="198.51.100.20")
    lim.acertou(conta="pessoa1@example.com", endereco="203.0.113.7")           # acertar a própria conta…
    assert not _passou(lim, conta="outra@example.com", endereco="203.0.113.7")  # …não limpa o placar do endereço


def test_teto_geral_e_janela_deslizante(armazem):
    r = Relogio()
    lim = _lim(armazem, (Janela((), maximo=3, segundos=60),), r)
    for _ in range(3):
        lim.tentativa()
        r.anda(10)
    with pytest.raises(MuitasTentativas) as e:                                # 0, 10, 20 → em 30 espera a de 0 sair
        lim.tentativa()
    assert e.value.espere == 30 and e.value.regra == "geral"
    r.anda(30)
    lim.tentativa()
    assert not _passou(lim)


def test_a_maior_espera_entre_as_regras_que_barraram(armazem):
    r = Relogio()
    lim = _lim(armazem, (Janela(("conta",), 1, 60), Janela(("conta",), 2, HORA)), r)
    lim.tentativa(conta="a")
    r.anda(60)
    lim.tentativa(conta="a")
    with pytest.raises(MuitasTentativas) as e:
        lim.tentativa(conta="a")
    assert e.value.espere == HORA - 60


def test_janela_que_zera_no_acerto(armazem):
    lim = _lim(armazem, (Janela(("conta",), 2, HORA, zera_no_acerto=True), Janela(("endereco",), 3, HORA)))
    lim.tentativa(conta="a", endereco="x")
    lim.tentativa(conta="a", endereco="x")
    lim.acertou(conta="a", endereco="x")
    lim.tentativa(conta="a", endereco="x")                                     # a da conta zerou…
    assert not _passou(lim, conta="b", endereco="x")                          # …a do endereço não


# ------------------------------------------------------------------ valores, chaves e escopos
def test_maiusculas_e_espacos_nao_driblam(armazem):
    lim = _lim(armazem, (Progressiva(("conta",), maximo=2),))
    lim.tentativa(conta="maria@example.com")
    lim.tentativa(conta="  Maria@Example.COM ")
    assert not _passou(lim, conta="MARIA@example.com")


def test_escopos_nao_se_misturam(armazem):
    login = _lim(armazem, (Progressiva(("conta",), maximo=1),), escopo="login")
    fator = _lim(armazem, (Progressiva(("conta",), maximo=1),), escopo="2fa")
    login.tentativa(conta="a")
    assert not _passou(login, conta="a")
    assert _passou(fator, conta="a")


@pytest.mark.parametrize("valores", [
    {"conta": "a"},                                        # falta o endereço
    {"conta": "a", "endereco": "x", "ip": "x"},            # nome a mais (erro de digitação não vira regra desligada)
    {"conta": None, "endereco": "x"},
])
def test_valor_faltando_ou_a_mais_e_erro(armazem, valores):
    lim = _lim(armazem)
    with pytest.raises(ValueError):
        lim.tentativa(**valores)
    with pytest.raises(ValueError):
        lim.acertou(**valores)


@pytest.mark.parametrize("fazer", [
    lambda: Janela((), 3, 60, zera_no_acerto=True),
    lambda: Janela(("conta",), 0, 60),
    lambda: Janela(("Conta",), 3, 60),
    lambda: Janela(("conta", "conta"), 3, 60),
    lambda: Janela("conta", 3, 60),                        # faltou a vírgula da tupla
    lambda: Progressiva(()),
    lambda: Progressiva(("conta",), base=2 * DIA),
    lambda: Progressiva(("conta",), teto=DIA, esquece=DIA),
    lambda: li.Limitador(CHAVE, li.ArmazemMemoria(), ()),
    lambda: li.Limitador(b"curta", li.ArmazemMemoria()),
    lambda: li.Limitador(CHAVE, li.ArmazemMemoria(), (Janela(("conta",), 3, 60), Janela(("conta",), 5, 60))),
    lambda: li.Limitador(CHAVE, li.ArmazemMemoria(), escopo=""),
    lambda: li.Limitador(CHAVE, li.ArmazemMemoria(), ("conta",)),
    lambda: li.ArmazemSqlite(":memory:", tabela="x; DROP TABLE y"),
])
def test_configuracao_invalida_e_recusada(fazer):
    with pytest.raises((ValueError, TypeError)):
        fazer()


def test_mensagem_igual_para_todos():
    e = MuitasTentativas(61, "conta+endereco")
    assert str(e) == "muitas tentativas; tente de novo em 2 min" and e.minutos == 2
    assert MuitasTentativas(0.2, "geral").espere == 1
    assert MuitasTentativas(90 * MINUTO, "conta").quando == "90 min"
    assert MuitasTentativas(DIA, "conta").quando == "24 h"


# ------------------------------------------------------------------ armazenamento
def _bytes_da_pasta(pasta: Path) -> bytes:
    return b"".join(p.read_bytes() for p in pasta.iterdir() if p.is_file())


def test_o_arquivo_nao_tem_email_nem_endereco(tmp_path):
    lim = _lim(li.ArmazemSqlite(tmp_path / "tentativas.db"))
    for _ in range(3):
        lim.tentativa(conta="maria.silva@example.com", endereco="203.0.113.77")
    cru = _bytes_da_pasta(tmp_path).lower()                                   # o .db e o -wal
    for pedaco in (b"maria", b"silva", b"example", b"203.0.113", b"113.77"):
        assert pedaco not in cru                                              # o controle é o teste abaixo


def test_controle_a_varredura_acharia_um_valor_em_claro(tmp_path):
    a = li.ArmazemSqlite(tmp_path / "t.db")
    a.atualizar(["maria.silva@example.com"], 0, lambda _: {"maria.silva@example.com": ({"m": [0]}, 10)})
    assert b"maria.silva" in _bytes_da_pasta(tmp_path)


@pytest.mark.parametrize("tipo", ["memoria", "sqlite", "dois_processos"])
def test_corrida_vinte_ao_mesmo_tempo_so_cinco_passam(tmp_path, tipo):
    if tipo == "memoria":
        armazens = [li.ArmazemMemoria()] * 2
    elif tipo == "sqlite":
        armazens = [li.ArmazemSqlite(tmp_path / "t.db")] * 2
    else:                                                                     # 2 objetos no mesmo arquivo = 2 processos
        armazens = [li.ArmazemSqlite(tmp_path / "t.db"), li.ArmazemSqlite(tmp_path / "t.db")]
    r = Relogio()
    lims = [_lim(a, (Progressiva(("conta",), maximo=5),), r) for a in armazens]
    largada, resultados = threading.Barrier(20), []

    def tentar(i):
        largada.wait()
        try:
            resultados.append(_passou(lims[i % 2], conta="maria@example.com"))
        except Exception as e:                                                # erro inesperado também é resultado
            resultados.append(e)

    troca = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)                    # troca de fio o tempo todo: uma corrida sem trava aparece
    try:
        fios = [threading.Thread(target=tentar, args=(i,)) for i in range(20)]
        for f in fios:
            f.start()
        for f in fios:
            f.join()
    finally:
        sys.setswitchinterval(troca)
    assert sorted(map(repr, resultados)) == ["False"] * 15 + ["True"] * 5    # 5 passam, 15 barradas, nada quebra


def test_linhas_vencidas_somem(tmp_path):
    for a in (li.ArmazemMemoria(), li.ArmazemSqlite(tmp_path / "t.db")):
        r = Relogio()
        lim = _lim(a, (Janela(("conta",), 3, 60), Progressiva(("endereco",), maximo=50)), r)
        for i in range(10):
            lim.tentativa(conta=f"c{i}", endereco="x")
        contar = (lambda: len(a)) if isinstance(a, li.ArmazemMemoria) else a.linhas
        assert contar() == 11
        r.anda(61)
        lim.tentativa(conta="nova", endereco="x")
        assert contar() == 2                                                  # as 10 janelas venceram
        r.anda(2 * DIA + 1)
        lim.tentativa(conta="outra", endereco="y")
        assert contar() == 2                                                  # e a progressiva também
