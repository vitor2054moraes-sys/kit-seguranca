"""Cofre: o roteador (com um cofre de teste), o DPAPI no Windows e o AES-256-GCM onde há `cryptography`."""
import base64
import importlib.util
import secrets
import sys

import pytest

from kit_seguranca import cofre

TEM_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None


class CofreDeTeste:
    """Só para testar o roteador: troca os bytes por outros reversíveis (NÃO é cifra)."""
    def __init__(self, nome="teste"):
        self.nome = nome

    def proteger(self, dados):
        return bytes(b ^ 0x5A for b in dados)

    def abrir(self, dados):
        return bytes(b ^ 0x5A for b in dados)


def test_roteador_marca_quem_cifrou_e_abre_pelo_nome():
    r = cofre.Roteador([CofreDeTeste("a"), CofreDeTeste("b")], padrao="a")
    t = r.proteger_texto("Maria")
    assert t.startswith("a:") and r.protegido(t) and r.abrir_texto(t) == "Maria"
    b = r.proteger(b"%PDF documento")
    assert b.startswith(b"KIT1a:") and r.abrir(b) == b"%PDF documento"
    r2 = cofre.Roteador([CofreDeTeste("a"), CofreDeTeste("b")], padrao="b")    # trocou o padrão...
    assert r2.abrir_texto(t) == "Maria" and r2.proteger_texto("x").startswith("b:")   # ...e o antigo ainda abre
    assert not r.protegido("texto em claro") and not r.protegido("c:abc")


def test_roteador_recusa_o_que_nao_conhece():
    r = cofre.Roteador([CofreDeTeste("a")], padrao="a")
    with pytest.raises(cofre.CofreIndisponivel):
        r.abrir_texto("aesgcm:" + base64.b64encode(b"x").decode())
    with pytest.raises(ValueError):
        r.abrir(b"sem cabecalho")
    with pytest.raises(cofre.CofreIndisponivel):
        cofre.Roteador([CofreDeTeste("a")], padrao="zzz")


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI só no Windows")
def test_dpapi_de_verdade():
    d = cofre.CofreDpapi(entropia=b"app-de-teste")
    assert d.abrir(d.proteger(b"segredo")) == b"segredo"
    with pytest.raises(OSError):
        cofre.CofreDpapi(entropia=b"OUTRO-app").abrir(d.proteger(b"segredo"))   # a entropia amarra ao app


@pytest.mark.skipif(sys.platform == "win32", reason="fora do Windows")
def test_sem_windows_o_dpapi_recusa():
    with pytest.raises(cofre.CofreIndisponivel):
        cofre.CofreDpapi()


@pytest.mark.skipif(not TEM_CRYPTOGRAPHY, reason="sem a biblioteca cryptography (extra aesgcm)")
def test_aes_gcm_autentica_e_recusa_chave_errada():
    c = cofre.CofreAesGcm(secrets.token_bytes(32))
    a = c.proteger(b"segredo")
    assert a != c.proteger(b"segredo") and c.abrir(a) == b"segredo"           # nonce aleatório a cada vez
    with pytest.raises(ValueError, match="alterado"):
        c.abrir(a[:-1] + bytes([a[-1] ^ 1]))
    with pytest.raises(ValueError, match="OUTRA chave"):
        cofre.CofreAesGcm(secrets.token_bytes(32)).abrir(a)
    with pytest.raises(cofre.CofreIndisponivel):
        cofre.CofreAesGcm(b"curta")


@pytest.mark.skipif(not TEM_CRYPTOGRAPHY, reason="sem a biblioteca cryptography (extra aesgcm)")
def test_chave_mestra_do_ambiente_e_padrao_do_sistema(monkeypatch, tmp_path):
    chave = cofre.nova_chave_mestra()
    monkeypatch.setenv("KIT_CHAVE_MESTRA", chave)
    r = cofre.padrao_do_sistema()
    assert r.abrir_texto(r.proteger_texto("x")) == "x" and "aesgcm" in r.cofres
    monkeypatch.delenv("KIT_CHAVE_MESTRA")
    (tmp_path / "segredo").write_text(chave + "\n", encoding="ascii")
    monkeypatch.setenv("KIT_CHAVE_MESTRA_ARQUIVO", str(tmp_path / "segredo"))
    assert cofre.chave_mestra_do_ambiente() == base64.b64decode(chave)


def test_sem_chave_mestra_recusa(monkeypatch):
    monkeypatch.delenv("KIT_CHAVE_MESTRA", raising=False)
    monkeypatch.delenv("KIT_CHAVE_MESTRA_ARQUIVO", raising=False)
    with pytest.raises(cofre.CofreIndisponivel):
        cofre.chave_mestra_do_ambiente()
    monkeypatch.setenv("KIT_CHAVE_MESTRA", "não é base64!")
    with pytest.raises(cofre.CofreIndisponivel):
        cofre.chave_mestra_do_ambiente()
    assert len(base64.b64decode(cofre.nova_chave_mestra())) == 32


# ------------------------------------------------------------------ contexto: amarra o valor à linha e à coluna
@pytest.fixture
def cofre_do_sistema(monkeypatch):
    if sys.platform != "win32":
        pytest.importorskip("cryptography")
        monkeypatch.setenv("KIT_CHAVE_MESTRA", cofre.nova_chave_mestra())
    return cofre.padrao_do_sistema(dado_associado=b"teste-contexto/v1")


def test_contexto_amarra_o_valor_ao_lugar_dele(cofre_do_sistema):
    r = cofre_do_sistema
    nome_1 = r.proteger_texto("Maria", contexto="clientes/1/nome")
    assert r.abrir_texto(nome_1, contexto="clientes/1/nome") == "Maria"
    assert r.abrir_texto(nome_1, contexto=b"clientes/1/nome") == "Maria"           # str ou bytes, tanto faz
    for errado in ("clientes/2/nome", "clientes/1/email", ""):                     # outra linha, outra coluna, nenhum
        with pytest.raises(cofre.DadoRecusado):
            r.abrir_texto(nome_1, contexto=errado)
    sem = r.proteger_texto("Maria")                                                # sem contexto: igual à 0.2.0
    assert r.abrir_texto(sem) == "Maria"
    with pytest.raises(cofre.DadoRecusado):
        r.abrir_texto(sem, contexto="clientes/1/nome")
    b = r.proteger(b"%PDF", contexto="docs/7")
    assert r.abrir(b, contexto="docs/7") == b"%PDF"
    with pytest.raises(cofre.DadoRecusado):
        r.abrir(b, contexto="docs/8")


def test_contexto_nao_se_confunde_com_o_dado_associado_do_app():
    """O separador (byte nulo) não pode aparecer no dado associado do app: assim, app "a" + contexto "b" nunca vira os
    mesmos bytes que outro app."""
    if sys.platform == "win32":
        with pytest.raises(ValueError, match="nulo"):
            cofre.CofreDpapi(entropia=b"app\x00b")
    if TEM_CRYPTOGRAPHY:
        with pytest.raises(ValueError, match="nulo"):
            cofre.CofreAesGcm(secrets.token_bytes(32), dado_associado=b"app\x00b")


def test_cofre_que_nao_aceita_contexto_recusa_em_vez_de_ignorar():
    r = cofre.Roteador([CofreDeTeste("a")], padrao="a")             # o CofreDeTeste não tem o parâmetro contexto
    assert r.abrir_texto(r.proteger_texto("x")) == "x"              # sem contexto, segue funcionando
    with pytest.raises(cofre.CofreIndisponivel, match="contexto"):
        r.proteger_texto("x", contexto="clientes/1/nome")
    with pytest.raises(cofre.CofreIndisponivel, match="contexto"):
        r.abrir_texto(r.proteger_texto("x"), contexto="clientes/1/nome")


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI só no Windows")
def test_dpapi_recusado_continua_oserror_e_e_dado_recusado():
    d = cofre.CofreDpapi(entropia=b"app-de-teste")
    with pytest.raises(OSError) as e:
        d.abrir(d.proteger(b"segredo", contexto=b"linha/1"), contexto=b"linha/2")
    assert isinstance(e.value, cofre.DadoRecusado)
