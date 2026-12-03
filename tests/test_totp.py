"""TOTP contra os vetores oficiais da RFC 6238 (apêndice B) e as garantias de uso único."""
import base64

import pytest

from kit_seguranca import totp

# RFC 6238, apêndice B: as sementes em ASCII e os códigos de 8 dígitos por instante
SEMENTES = {"sha1": b"12345678901234567890", "sha256": b"12345678901234567890123456789012",
            "sha512": b"1234567890123456789012345678901234567890123456789012345678901234"}
VETORES = [
    (59, "94287082", "46119246", "90693936"),
    (1111111109, "07081804", "68084774", "25091201"),
    (1111111111, "14050471", "67062674", "99943326"),
    (1234567890, "89005924", "91819424", "93441116"),
    (2000000000, "69279037", "90698825", "38618901"),
    (20000000000, "65353130", "77737706", "47863826"),
]


@pytest.mark.parametrize("instante,sha1,sha256,sha512", VETORES)
def test_vetores_da_rfc_6238(instante, sha1, sha256, sha512):
    for algoritmo, esperado in (("sha1", sha1), ("sha256", sha256), ("sha512", sha512)):
        t = totp.Totp("RFC", digitos=8, algoritmo=algoritmo)
        segredo = base64.b32encode(SEMENTES[algoritmo]).decode().rstrip("=")
        assert t.codigo(segredo, t.passo_de(instante)) == esperado, (algoritmo, instante)


def test_janela_de_um_passo_e_uso_unico():
    t, s = totp.Totp("Exemplo"), totp.novo_segredo()
    agora = 1_700_000_000
    passo = t.passo_de(agora)
    assert t.verificar(s, t.codigo(s, passo - 1), agora) == passo - 1         # celular atrasado: aceita
    assert t.verificar(s, t.codigo(s, passo + 1), agora) == passo + 1         # adiantado: aceita
    assert t.verificar(s, t.codigo(s, passo + 2), agora) is None              # fora da janela
    aceito = t.verificar(s, t.codigo(s, passo), agora)
    assert t.verificar(s, t.codigo(s, passo), agora, ultimo_passo=aceito) is None     # o MESMO código não vale de novo
    assert t.verificar(s, t.codigo(s, passo - 1), agora, ultimo_passo=aceito) is None  # nem um anterior


def test_so_digitos_ascii_e_com_espacos():
    t, s = totp.Totp("Exemplo"), totp.novo_segredo()
    agora = 1_700_000_000
    c = t.codigo(s, t.passo_de(agora))
    assert t.verificar(s, f" {c[:3]} {c[3:]} ", agora) is not None
    arabe = c.translate(str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩"))             # \d aceitaria; [0-9] não
    assert t.verificar(s, arabe, agora) is None and t.verificar(s, "12345", agora) is None


def test_uri_e_segredo():
    s = totp.novo_segredo()
    assert len(base64.b32decode(s + "=" * (-len(s) % 8))) == 20                # 160 bits
    u = totp.Totp("Meu App").uri(s, "admin")
    assert u.startswith("otpauth://totp/Meu%20App%3Aadmin?secret=") and "&issuer=Meu%20App&algorithm=SHA1&digits=6&period=30" in u
    with pytest.raises(ValueError):
        totp.Totp("x", algoritmo="md5")


def test_codigos_de_recuperacao():
    c = totp.novo_codigo_recuperacao()
    assert len(c) == 29 and c.count("-") == 5
    assert totp.normalizar_recuperacao(c.upper().replace("-", " ")) == c.replace("-", "")
    assert totp.normalizar_recuperacao("curto") is None
    chave = b"k" * 32
    assert totp.guardar_recuperacao(chave, c) == totp.guardar_recuperacao(chave, c.upper())
    assert c.replace("-", "") not in totp.guardar_recuperacao(chave, c)
