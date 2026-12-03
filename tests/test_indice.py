"""Índice cego: igualdade depois da normalização, separação por contexto e por chave, e o formato fixado."""
import hashlib
import hmac

import pytest

from kit_seguranca.indice import (IndiceCego, mascarar_documento, normalizar_documento, normalizar_email,
                                  normalizar_texto)

CHAVE = bytes(range(32))


def test_o_mesmo_valor_em_qualquer_formato_da_o_mesmo_indice():
    email = IndiceCego(CHAVE, "email", normalizar_email)
    assert email.indice(" Maria@Example.COM ") == email.indice("maria@example.com")
    assert len(email.indice("maria@example.com")) == 64
    cpf = IndiceCego(CHAVE, "cpf", normalizar_documento)
    assert cpf.indice("529.982.247-25") == cpf.indice("52998224725") == cpf.indice(" 529 982 247 25 ")
    assert cpf.indice("52998224725") != cpf.indice("52998224726")
    nome = IndiceCego(CHAVE, "nome")
    assert nome.indice("José  da Silva") == nome.indice("JOSE DA SILVA") == nome.indice("jose da silva")


def test_formato_fixo():
    """Mudar a normalização ou o formato invalida todos os índices já gravados: este teste segura o contrato."""
    esperado = hmac.new(CHAVE, b"cpf\x0052998224725", hashlib.sha256).hexdigest()
    assert IndiceCego(CHAVE, "cpf", normalizar_documento).indice("529.982.247-25") == esperado
    assert esperado != hashlib.sha256(b"52998224725").hexdigest()        # não é o SHA-256 puro (que se desfaz)


def test_contexto_e_chave_separam_os_indices():
    outra_chave = bytes(reversed(CHAVE))
    indices = {IndiceCego(CHAVE, "email").indice("x"), IndiceCego(CHAVE, "cpf").indice("x"),
               IndiceCego(outra_chave, "email").indice("x")}
    assert len(indices) == 3


def test_confere_em_tempo_constante():
    cpf = IndiceCego(CHAVE, "cpf", normalizar_documento)
    guardado = cpf.indice("529.982.247-25")
    assert cpf.confere("52998224725", guardado)
    assert not cpf.confere("52998224726", guardado)


@pytest.mark.parametrize("chave, contexto", [(b"curta", "email"), (CHAVE, "E-mail"), (CHAVE, ""), (CHAVE, "a" * 65)])
def test_recusa_chave_curta_e_contexto_invalido(chave, contexto):
    with pytest.raises(ValueError):
        IndiceCego(chave, contexto)


def test_recusa_valor_vazio_depois_de_normalizar():
    with pytest.raises(ValueError):
        IndiceCego(CHAVE, "cpf", normalizar_documento).indice(" .-/ ")
    with pytest.raises(ValueError):
        IndiceCego(CHAVE, "email", normalizar_email).indice("")


def test_normalizacoes():
    assert normalizar_documento("12.345.678/0001-95") == "12345678000195"
    assert normalizar_documento("١٢٣") == ""                   # dígitos de outras escritas não contam
    assert normalizar_texto("  Conceição   ÁVILA ") == "conceicao avila"


def test_mascarar_documento():
    assert mascarar_documento("529.982.247-25") == "•••.•••.•••-25"
    assert mascarar_documento("12.345.678/0001-95") == "••••••••••••95"
    assert mascarar_documento("1234", visiveis=4) == "1234"
    assert mascarar_documento("") == ""
