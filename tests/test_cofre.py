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
