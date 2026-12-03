"""O exemplo do README roda de verdade (não fica desatualizado)."""
import runpy
import sys
from pathlib import Path

import pytest

EXEMPLO = Path(__file__).resolve().parent.parent / "exemplos" / "fluxo_de_login.py"


def test_fluxo_de_login_roda(capsys, monkeypatch):
    if sys.platform != "win32":
        pytest.importorskip("cryptography")                    # fora do Windows o cofre padrão é o AES-GCM
    runpy.run_path(str(EXEMPLO), run_name="__main__")
    saida = capsys.readouterr().out
    assert "código aceito: True | repetido aceito: False" in saida
    assert "'ok': True" in saida and "use pelo menos 12" in saida              # a senha fraca foi recusada
