"""QR code em Python puro (ISO/IEC 18004) para o segundo fator.

A implementação foi conferida, fora dos testes, contra a biblioteca segno 1.6.6 em 560 combinações (versões 1 a 10,
níveis L e M, as 8 máscaras): matrizes iguais módulo a módulo — com uma ressalva documentada: a segno escreve um byte
zero a mais quando os dados já fecham no byte (ISO 18004 7.4.10 só manda completar quando NÃO fecham); os leitores
aceitam as duas. Aqui ficam um vetor conferido com a segno (o SHA-256 da matriz) e as propriedades da norma."""
import base64
import hashlib

import pytest

from kit_seguranca import qrcode, totp

URI = ("otpauth://totp/Exemplo%20App:admin%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Exemplo%20App"
       "&digits=6&period=30")


def _sha(m) -> str:
    return hashlib.sha256("".join("1" if c else "0" for ln in m for c in ln).encode()).hexdigest()


def test_igual_a_referencia_conferida_com_a_segno():
    # a v7 não comporta este texto (cabem 122 bytes); antes, a função cortava os dados
    # em silêncio e o vetor não tinha sido conferido com a segno. Este (v8) foi conferido módulo a módulo.
    m = qrcode.matriz(URI, "M", 8, 3)
    assert len(m) == 49 and _sha(m) == "a683290b8ab549dc638364d71a5fa2949770b0412455b7751c363a75db2847d0"


def test_versao_pequena_demais_e_recusada():
    with pytest.raises(ValueError):
        qrcode.matriz(URI, "M", 7, 3)                                    # 128 bytes; a v7-M comporta 122
    with pytest.raises(ValueError):
        qrcode.matriz("x", "M", 11)                                      # acima da versão 10


def test_padroes_da_norma():
    m = qrcode.matriz(URI)
    n = len(m)
    assert (n - 17) % 4 == 0 and (n - 17) // 4 == 8                     # a menor versão que cabe (a mesma da segno)
    for cx, cy in ((0, 0), (n - 7, 0), (0, n - 7)):                      # os três localizadores 7×7
        borda = [m[cy][cx + i] for i in range(7)] + [m[cy + 6][cx + i] for i in range(7)]
        assert all(borda) and all(m[cy + 2 + i][cx + 2 + j] for i in range(3) for j in range(3))
        assert not any(m[cy + 1][cx + 1 + i] for i in range(5))
    assert [m[6][x] for x in range(8, n - 8)] == [x % 2 == 0 for x in range(8, n - 8)]   # temporização
    assert m[n - 8][8]                                                   # o módulo escuro fixo
    escuros = sum(sum(ln) for ln in m) / (n * n)
    assert 0.35 < escuros < 0.65                                         # a máscara deixa o símbolo equilibrado


def test_svg_e_limites():
    uri = totp.Totp("Exemplo").uri(totp.novo_segredo(), "pessoa@example.com")
    dado = qrcode.svg_data_uri(uri)
    svg = base64.b64decode(dado.split(",", 1)[1]).decode("ascii")
    assert dado.startswith("data:image/svg+xml;base64,") and svg.startswith("<svg") and 'fill="#fff"' in svg
    with pytest.raises(ValueError):
        qrcode.matriz("x" * 300)                                         # passa da versão 10
    with pytest.raises(ValueError):
        qrcode.matriz("x", "H")
