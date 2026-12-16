"""Segundo fator completo: cadastro que só vale confirmado, uso único, recuperação, bloqueio do TOTP, corrida e o que
fica gravado."""
import base64
import hashlib
import secrets
import threading

import pytest

from kit_seguranca import limitador as li
from kit_seguranca import totp
from kit_seguranca.segundo_fator import SegundoFator

CHAVE = secrets.token_bytes(32)
GERADOR = totp.Totp("Exemplo")


class Relogio:
    def __init__(self, t: float = 1_800_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


class CofreFalso:
    """Cifra de brinquedo (XOR com chave) que, como o cofre de verdade, só abre no mesmo contexto. Roda em qualquer
    sistema, sem DPAPI nem cryptography."""

    def __init__(self) -> None:
        self._k = secrets.token_bytes(32)

    def _fluxo(self, contexto, n):
        ctx = contexto.encode() if isinstance(contexto, str) else contexto
        bloco, i = b"", 0
        while len(bloco) < n:
            bloco += hashlib.sha256(self._k + ctx + i.to_bytes(4, "big")).digest()
            i += 1
        return bloco[:n]

    def proteger_texto(self, texto, contexto=b""):
        dados = ("ok:" + texto).encode()
        return base64.b64encode(bytes(a ^ b for a, b in zip(dados, self._fluxo(contexto, len(dados))))).decode()

    def abrir_texto(self, guardado, contexto=b""):
        dados = base64.b64decode(guardado)
        claro = bytes(a ^ b for a, b in zip(dados, self._fluxo(contexto, len(dados))))
        if not claro.startswith(b"ok:"):
            raise ValueError("contexto errado")
        return claro[3:].decode()


@pytest.fixture(params=["memoria", "sqlite"])
def armazem(request, tmp_path):
    return li.ArmazemMemoria() if request.param == "memoria" else li.ArmazemSqlite(tmp_path / "fator.db", "fatores")


def fator(armazem, relogio=None, **k):
    return SegundoFator(CHAVE, armazem, CofreFalso(), GERADOR, relogio=relogio or Relogio(), **k)


def cadastrado(armazem, conta="maria@example.com"):
    r = Relogio()
    sf = fator(armazem, r)
    cad = sf.iniciar(conta)
    codigos = sf.confirmar(conta, GERADOR.codigo(cad.segredo, GERADOR.passo_de(r.t)))
    assert codigos
    r.t += 30
    return sf, r, cad.segredo, codigos


def agora(segredo, r):
    return GERADOR.codigo(segredo, GERADOR.passo_de(r.t))


def test_so_vale_depois_de_confirmar(armazem):
    r = Relogio()
    sf = fator(armazem, r)
    cad = sf.iniciar("maria@example.com")
    assert cad.uri.startswith("otpauth://totp/Exemplo%3Amaria%40example.com?secret=")
    assert not sf.ativo("maria@example.com")
    assert sf.conferir("maria@example.com", agora(cad.segredo, r)) is None, "cadastro pendente não entra"
    assert sf.confirmar("maria@example.com", "000000" if agora(cad.segredo, r) != "000000" else "111111") is None
    assert not sf.ativo("maria@example.com"), "código errado não ativa (quem escaneou errado não fica trancado)"
    codigos = sf.confirmar("maria@example.com", agora(cad.segredo, r))
    assert len(codigos) == 10 and len(set(codigos)) == 10
    assert sf.ativo("maria@example.com") and sf.restantes("maria@example.com") == 10
    with pytest.raises(ValueError):
        sf.iniciar("maria@example.com")                      # ativo: trocar só zerando antes
    assert sf.confirmar("maria@example.com", agora(cad.segredo, r)) is None, "confirmar de novo não gera códigos"


def test_novo_cadastro_troca_o_pendente(armazem):
    r = Relogio()
    sf = fator(armazem, r)
    velho = sf.iniciar("ana@example.com")
    novo = sf.iniciar("ana@example.com")
    assert sf.confirmar("ana@example.com", agora(velho.segredo, r)) is None or velho.segredo == novo.segredo
    assert sf.confirmar("ana@example.com", agora(novo.segredo, r))


def test_codigo_do_aplicativo_uso_unico(armazem):
    sf, r, segredo, _ = cadastrado(armazem)
    codigo = agora(segredo, r)
    assert sf.conferir("maria@example.com", codigo) == "totp"
    assert sf.conferir("maria@example.com", codigo) is None, "o mesmo código não vale duas vezes"
    r.t += 30
    assert sf.conferir("maria@example.com", " ".join(agora(segredo, r))) == "totp", "espaços tudo bem"


def test_codigo_de_recuperacao_uso_unico(armazem):
    sf, _, _, codigos = cadastrado(armazem)
    assert sf.conferir("maria@example.com", codigos[0].upper().replace("-", " ")) == "recuperacao"
    assert sf.conferir("maria@example.com", codigos[0]) is None, "usado, não vale de novo"
    assert sf.restantes("maria@example.com") == 9
    assert sf.conferir("maria@example.com", "aaaa-bbbb-cccc-dddd-eeee-ffff") is None, "forma certa, código inventado"


def test_codigo_de_uma_conta_nao_abre_outra(armazem):
    sf, _, _, codigos = cadastrado(armazem)
    sf2, _, _, _ = cadastrado(armazem, "ana@example.com")
    assert sf2.conferir("ana@example.com", codigos[0]) is None
    assert sf.conferir("MARIA@example.com ", codigos[0]) == "recuperacao", "a conta não diferencia maiúsculas"


def test_chute_aos_poucos_trava_o_totp_mas_nao_a_recuperacao(armazem):
    sf, r, segredo, codigos = cadastrado(armazem)
    certo = agora(segredo, r)
    errado = f"{(int(certo) + 1) % 10 ** 6:06d}"
    for _ in range(10):
        assert sf.conferir("maria@example.com", errado) is None
    assert sf.totp_bloqueado("maria@example.com")
    assert sf.conferir("maria@example.com", certo) is None, "com 10 erros seguidos o código do aplicativo para"
    assert sf.conferir("maria@example.com", codigos[1]) == "recuperacao", "o de recuperação continua entrando"
    assert not sf.totp_bloqueado("maria@example.com"), "e o acerto zera a contagem"
    r.t += 30
    assert sf.conferir("maria@example.com", agora(segredo, r)) == "totp"


def test_erro_de_recuperacao_tambem_conta(armazem):
    sf, _, _, _ = cadastrado(armazem)
    for _ in range(10):
        sf.conferir("maria@example.com", "texto qualquer")
    assert sf.totp_bloqueado("maria@example.com")


def test_novos_codigos_invalidam_os_antigos(armazem):
    sf, _, _, antigos = cadastrado(armazem)
    novos = sf.novos_codigos("maria@example.com")
    assert not set(novos) & set(antigos)
    assert sf.conferir("maria@example.com", antigos[0]) is None
    assert sf.conferir("maria@example.com", novos[0]) == "recuperacao"
    with pytest.raises(ValueError):
        fator(armazem).novos_codigos("sem.fator@example.com")


def test_zerar(armazem):
    sf, r, segredo, codigos = cadastrado(armazem)
    assert sf.zerar("maria@example.com") is True
    assert not sf.ativo("maria@example.com")
    assert sf.conferir("maria@example.com", codigos[0]) is None
    assert sf.conferir("maria@example.com", agora(segredo, r)) is None
    assert sf.zerar("maria@example.com") is False
    sf.iniciar("maria@example.com")                          # e cadastra de novo


def test_semente_amarrada_a_conta(armazem):
    """Copiar a linha de uma conta para outra no banco não faz a semente abrir lá (o cofre confere o contexto)."""
    sf, r, segredo, _ = cadastrado(armazem)
    sf2 = SegundoFator(CHAVE, armazem, sf._cofre, GERADOR, relogio=r)
    a, b = sf._linha("maria@example.com"), sf._linha("ana@example.com")
    estado = {}
    armazem.atualizar([a], r(), lambda lidos: estado.update(lidos[a]) or {})
    armazem.atualizar([b], r(), lambda lidos: {b: (dict(estado), float("inf"))})
    with pytest.raises(ValueError):
        sf2.conferir("ana@example.com", agora(segredo, r))


@pytest.mark.parametrize("tipo", ["memoria", "sqlite"])
def test_corrida_o_mesmo_codigo_so_passa_uma_vez(tmp_path, tipo):
    armazem = li.ArmazemMemoria() if tipo == "memoria" else li.ArmazemSqlite(tmp_path / "fator.db")
    sf, r, segredo, codigos = cadastrado(armazem)
    resultados, largada = [], threading.Barrier(20)

    def tentar(codigo):
        largada.wait()
        resultados.append(sf.conferir("maria@example.com", codigo))

    # o TOTP primeiro: os 19 erros de cada rodada contam, e depois dela só a recuperação entraria
    for codigo, esperado in ((agora(segredo, r), "totp"), (codigos[2], "recuperacao")):
        resultados.clear()
        fios = [threading.Thread(target=tentar, args=(codigo,)) for _ in range(20)]
        for f in fios:
            f.start()
        for f in fios:
            f.join()
        assert resultados.count(esperado) == 1 and resultados.count(None) == 19


def test_o_arquivo_nao_tem_conta_semente_nem_codigo(tmp_path):
    armazem = li.ArmazemSqlite(tmp_path / "fator.db")
    sf, _, segredo, codigos = cadastrado(armazem)
    cru = b"".join(p.read_bytes() for p in tmp_path.iterdir() if p.is_file())
    for proibido in ["maria", "example.com", segredo, *[c.replace("-", "") for c in codigos], *codigos]:
        assert proibido.encode() not in cru, proibido


def test_configuracao_invalida_e_recusada():
    with pytest.raises(ValueError):
        SegundoFator(b"curta", li.ArmazemMemoria(), CofreFalso(), GERADOR)
    with pytest.raises(ValueError):
        SegundoFator(CHAVE, li.ArmazemMemoria(), CofreFalso(), GERADOR, codigos=2)
    with pytest.raises(ValueError):
        SegundoFator(CHAVE, li.ArmazemMemoria(), CofreFalso(), GERADOR, bloqueio_totp=1)
    with pytest.raises(ValueError):
        fator(li.ArmazemMemoria()).iniciar("  ")
