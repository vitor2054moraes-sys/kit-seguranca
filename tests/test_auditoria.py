"""Auditoria encadeada: cada tipo de adulteração aparece, e a numeração aguenta escritas ao mesmo tempo."""
import json
import secrets
import sqlite3
import threading

import pytest

from kit_seguranca import auditoria as au

CHAVE = secrets.token_bytes(32)


@pytest.fixture
def sqlite(tmp_path):
    caminho = tmp_path / "auditoria.db"
    return caminho, au.Auditoria(CHAVE, au.ArmazemSqlite(caminho), ancora=tmp_path / "auditoria.ancora")


def _sql(caminho, comando, *args):
    c = sqlite3.connect(caminho, isolation_level=None)
    c.execute(comando, args)
    c.close()


def test_cadeia_integra(sqlite):
    _, a = sqlite
    for i in range(5):
        a.registrar("usuario:1", "caso.ver", {"caso": i})
    assert a.verificar() == {"ok": True, "total": 5, "quebra_em": None, "motivo": None}


@pytest.mark.parametrize("ataque,motivo,quebra", [
    ("UPDATE auditoria SET detalhe_json = '{\"caso\":99}' WHERE seq = 3", "registro alterado", 3),
    ("DELETE FROM auditoria WHERE seq = 3", "registro faltando", 3),
    ("DELETE FROM auditoria WHERE seq = 5", "fim da cadeia faltando (a âncora diz 5 registros)", 5),
    ("DELETE FROM auditoria", "fim da cadeia faltando (a âncora diz 5 registros)", 1),
])
def test_adulteracao_aparece(sqlite, ataque, motivo, quebra):
    caminho, a = sqlite
    for i in range(5):
        a.registrar("usuario:1", "caso.ver", {"caso": i})
    _sql(caminho, ataque)
    v = a.verificar()
    assert not v["ok"] and v["motivo"] == motivo and v["quebra_em"] == quebra


def test_recalcular_sem_a_chave_nao_adianta(sqlite):
    caminho, a = sqlite
    for i in range(3):
        a.registrar("sistema", "tarefa", {"i": i})
    outra = au.Auditoria(secrets.token_bytes(32), au.ArmazemSqlite(caminho), ancora=None)
    assert outra.verificar()["motivo"] == "registro alterado"                 # outra chave: a cadeia não confere


def test_ancora_adulterada(sqlite, tmp_path):
    _, a = sqlite
    a.registrar("sistema", "x")
    arq = tmp_path / "auditoria.ancora"
    d = json.loads(arq.read_text(encoding="utf-8"))
    arq.write_text(json.dumps({**d, "seq": 0}), encoding="utf-8")
    assert a.verificar()["motivo"] == "âncora adulterada ou ilegível"


def test_sem_dado_pessoal():
    a = au.Auditoria(CHAVE, au.ArmazemMemoria())
    for detalhe in ({"cpf": "529.982.247-25"}, {"cnpj": "11.222.333/0001-81"}, {"para": "maria@example.com"}):
        with pytest.raises(au.DadoPessoalNaAuditoria):
            a.registrar("sistema", "x", detalhe)
    assert a.verificar()["total"] == 0
    with pytest.raises(ValueError):
        au.Auditoria(b"curta", au.ArmazemMemoria())


def test_numeracao_sem_buraco_com_escritas_ao_mesmo_tempo(sqlite):
    _, a = sqlite
    erros = []

    def escrever(n):
        try:
            for i in range(10):
                a.registrar(f"fio:{n}", "teste", {"i": i})
        except Exception as e:  # noqa: BLE001
            erros.append(repr(e))

    fios = [threading.Thread(target=escrever, args=(n,)) for n in range(6)]
    for f in fios:
        f.start()
    for f in fios:
        f.join()
    assert not erros and a.verificar() == {"ok": True, "total": 60, "quebra_em": None, "motivo": None}
