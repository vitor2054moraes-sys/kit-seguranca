"""O exemplo do README roda de verdade (não fica desatualizado)."""
import runpy
import sys
from pathlib import Path

import pytest

from kit_seguranca import cofre

EXEMPLOS = Path(__file__).resolve().parent.parent / "exemplos"


def _rodar(nome, capsys, monkeypatch):
    if sys.platform != "win32":
        pytest.importorskip("cryptography")                    # fora do Windows o cofre padrão é o AES-GCM
        monkeypatch.setenv("KIT_CHAVE_MESTRA", cofre.nova_chave_mestra())   # e a chave não vaza para os outros testes
    runpy.run_path(str(EXEMPLOS / nome), run_name="__main__")
    return capsys.readouterr().out


def test_fluxo_de_login_roda(capsys, monkeypatch):
    saida = _rodar("fluxo_de_login.py", capsys, monkeypatch)
    assert "código aceito: True | repetido aceito: False" in saida
    assert "'ok': True" in saida and "use pelo menos 12" in saida              # a senha fraca foi recusada


def test_banco_protegido_roda(capsys, monkeypatch):
    saida = _rodar("banco_protegido.py", capsys, monkeypatch)
    assert "'cpf': '•••.•••.•••-25'" in saida and "login: True | senha errada: None" in saida
    assert "em claro nos arquivos: nada" in saida and "'ok': True" in saida
