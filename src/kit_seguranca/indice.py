"""Índice cego: achar um registro pelo e-mail ou pelo CPF SEM guardar o valor em claro no banco.

O campo fica em duas colunas:
- o valor CIFRADO (ver `cofre`), para mostrar quando precisa;
- o ÍNDICE = HMAC-SHA256(chave, contexto + valor normalizado), para BUSCAR por igualdade.

`WHERE email_indice = ?` acha o cliente sem que o banco saiba o e-mail.

Por que HMAC e não SHA-256 puro? Um CPF tem ~10^9 possibilidades (9 dígitos livres): o SHA-256 de todos se calcula em
segundos e "desfaz" o índice. Com HMAC, sem a CHAVE não há o que calcular. A chave fica no cofre/gerenciador de
segredos, NUNCA no banco.

- **Normalização antes do HMAC:** "Maria@Example.com " e "maria@example.com" são o mesmo e-mail; "529.982.247-25" e
  "52998224725", o mesmo CPF.
- **Contexto (separação de domínio):** o índice do e-mail e o do CPF nunca coincidem, mesmo com a mesma chave, e o mesmo
  valor em dois campos não pode ser cruzado.

Limites honestos:
- só busca por IGUALDADE (nada de "começa com" ou LIKE);
- o índice revela quando dois registros têm o mesmo valor;
- quem tem a chave E o banco consegue testar valores um a um. Por isso a chave fica separada do banco.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata
from collections.abc import Callable


def normalizar_email(valor: str) -> str:
    return (valor or "").strip().lower()


def normalizar_documento(valor: str) -> str:
    """CPF/CNPJ: só os dígitos ASCII (pontos, traço, barra e espaços não contam)."""
    return re.sub(r"[^0-9]", "", valor or "")


def normalizar_texto(valor: str) -> str:
    """Nome e texto livre: sem acento, minúsculo, com os espaços juntados ("José  da Silva" = "jose da silva")."""
    sem_acento = "".join(c for c in unicodedata.normalize("NFKD", valor or "") if not unicodedata.combining(c))
    return " ".join(sem_acento.casefold().split())


class IndiceCego:
    def __init__(self, chave: bytes, contexto: str, normalizar: Callable[[str], str] = normalizar_texto) -> None:
        """`chave`: 32 bytes ou mais, guardada no cofre (fora do banco). `contexto`: o nome do campo ("email", "cpf")."""
        if len(chave) < 32:
            raise ValueError("a chave do índice cego precisa de 32 bytes ou mais (secrets.token_bytes(32))")
        if not re.fullmatch(r"[a-z0-9_.-]{1,64}", contexto):
            raise ValueError("contexto: um nome curto para o campo, como 'email' ou 'cpf'")
        self._chave, self.contexto, self._normalizar = chave, contexto, normalizar

    def indice(self, valor: str) -> str:
        """O HMAC em hexadecimal (64 caracteres) — o que vai para a coluna de busca."""
        normal = self._normalizar(valor)
        if not normal:
            raise ValueError(f"valor vazio para o índice de {self.contexto}")
        return hmac.new(self._chave, f"{self.contexto}\x00{normal}".encode("utf-8"), hashlib.sha256).hexdigest()

    def confere(self, valor: str, indice_guardado: str) -> bool:
        """Compara em tempo constante (para conferir um valor contra o índice de UM registro)."""
        return hmac.compare_digest(self.indice(valor), indice_guardado)


def mascarar_documento(valor: str, visiveis: int = 2) -> str:
    """Para mostrar na tela sem expor o documento: "•••.•••.•••-25" (CPF) ou os últimos dígitos de qualquer número."""
    d = normalizar_documento(valor)
    if len(d) == 11:
        return f"•••.•••.•••-{d[-2:]}"
    return "•" * max(0, len(d) - visiveis) + d[-visiveis:]
