"""Exemplo: as cinco peças juntas num cadastro + login com segundo fator, auditado.

    python exemplos/fluxo_de_login.py

Roda em qualquer sistema. Para o cofre, usa o padrão do sistema: DPAPI no Windows, ou AES-GCM com KIT_CHAVE_MESTRA (este
exemplo cria uma chave descartável se não houver nenhuma e a `cryptography` estiver instalada).
"""
from __future__ import annotations

import os
import secrets
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from kit_seguranca import auditoria, cofre, qrcode, senhas, totp  # noqa: E402


def principal() -> None:
    pasta = Path(tempfile.mkdtemp(prefix="kit-exemplo-"))
    if sys.platform != "win32" and not os.environ.get("KIT_CHAVE_MESTRA"):
        os.environ["KIT_CHAVE_MESTRA"] = cofre.nova_chave_mestra()     # só no exemplo: na vida real, do gerenciador de segredos
    meu_cofre = cofre.padrao_do_sistema(dado_associado=b"exemplo/v1")
    trilha = auditoria.Auditoria(secrets.token_bytes(32), auditoria.ArmazemSqlite(pasta / "auditoria.db"),
                                 ancora=pasta / "auditoria.ancora")
    s = senhas.Senhas(senhas.Parametros(n=2 ** 14))          # mais leve só para o exemplo; o padrão é o da OWASP (2^17)
    dois_fatores = totp.Totp("Exemplo")

    # 1) cadastro: a política recusa a senha fraca; a boa vira hash scrypt
    print("senha 'senha123':", senhas.problemas("senha123"))
    hash_ = s.gerar_hash("girassol azul no telhado")
    segredo = totp.novo_segredo()
    guardado = meu_cofre.proteger_texto(segredo)                       # o segredo do 2º fator vai cifrado para o banco
    svg = qrcode.svg_data_uri(dois_fatores.uri(segredo, "maria"))      # o QR que o celular lê
    trilha.registrar("usuario:1", "conta.criada", {"fator": "totp"})
    print("cofre:", guardado.split(":")[0], "| QR:", svg[:40] + "…")

    # 2) login: senha → código do aplicativo (de uso único) → sessão
    agora = time.time()
    assert s.verificar("girassol azul no telhado", hash_)
    codigo = dois_fatores.codigo(meu_cofre.abrir_texto(guardado), dois_fatores.passo_de(agora))
    passo = dois_fatores.verificar(meu_cofre.abrir_texto(guardado), codigo, agora)
    print("código aceito:", passo is not None, "| repetido aceito:",
          dois_fatores.verificar(meu_cofre.abrir_texto(guardado), codigo, agora, ultimo_passo=passo) is not None)
    trilha.registrar("usuario:1", "login.ok", {"segundo_fator": True})

    # 3) a auditoria confere
    print("auditoria:", trilha.verificar())


if __name__ == "__main__":
    principal()
