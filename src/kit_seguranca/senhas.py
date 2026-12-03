"""Senhas: hash com scrypt (memória alta, resistente a GPU) e política de senha (NIST SP 800-63B).

- Hash no formato `scrypt$N$r$p$sal$hash` (base64): os parâmetros vão no próprio texto, então dá para endurecer depois
  e refazer o hash no próximo login (`precisa_rehash`).
- Padrão da OWASP para o scrypt: N=2^17, r=8, p=1 (~128 MiB e ~0,3 s por tentativa). No máximo `simultaneos` cálculos
  ao mesmo tempo: muitos logins juntos não derrubam o app por falta de memória.
- Comparação em tempo constante (`hmac.compare_digest`). `hash_falso` serve para o e-mail que não existe gastar o MESMO
  tempo no login: a resposta não revela quem tem conta.
- Política: de 12 a 128 caracteres, sem regras de composição. Recusa as 5000 senhas mais vazadas que cabem na política
  (SecLists, MIT), as repetitivas e as que contêm o nome ou o e-mail da pessoa. Sem troca periódica obrigatória.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import string
import threading
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

MIN_SENHA, MAX_SENHA = 12, 128
_DADOS = Path(__file__).resolve().parent / "dados"


@dataclass(frozen=True)
class Parametros:
    n: int = 2 ** 17
    r: int = 8
    p: int = 1
    tamanho: int = 32

    @property
    def memoria_max(self) -> int:
        return 2 * 128 * self.n * self.r * self.p      # o que o scrypt pede de memória, com folga


@lru_cache(maxsize=1)
def vazadas() -> frozenset[str]:
    arq = _DADOS / "senhas_comuns.txt"
    return frozenset(x for x in arq.read_text(encoding="utf-8").splitlines() if x and not x.startswith("#"))


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


class Senhas:
    def __init__(self, parametros: Parametros = Parametros(), simultaneos: int = 4) -> None:
        self.parametros = parametros
        self._vagas = threading.BoundedSemaphore(simultaneos)
        self._falso: str | None = None

    def gerar_hash(self, senha: str) -> str:
        q, sal = self.parametros, secrets.token_bytes(16)
        with self._vagas:
            h = hashlib.scrypt(senha.encode("utf-8"), salt=sal, n=q.n, r=q.r, p=q.p, maxmem=q.memoria_max,
                               dklen=q.tamanho)
        return f"scrypt${q.n}${q.r}${q.p}${_b64(sal)}${_b64(h)}"

    def verificar(self, senha: str, guardado: str) -> bool:
        try:
            alg, n, r, p, sal, h = guardado.split("$")
            if alg != "scrypt":
                return False
            esperado = base64.b64decode(h)
            q = Parametros(int(n), int(r), int(p), len(esperado))
            with self._vagas:
                calc = hashlib.scrypt(senha.encode("utf-8"), salt=base64.b64decode(sal), n=q.n, r=q.r, p=q.p,
                                      maxmem=q.memoria_max, dklen=q.tamanho)
            return hmac.compare_digest(calc, esperado)
        except (ValueError, TypeError):
            return False

    def precisa_rehash(self, guardado: str) -> bool:
        try:
            _alg, n, r, p, *_ = guardado.split("$")
            q = self.parametros
            return (int(n), int(r), int(p)) != (q.n, q.r, q.p)
        except ValueError:
            return True

    def hash_falso(self) -> str:
        """Para conta inexistente: `verificar(senha, hash_falso())` gasta o mesmo tempo de uma conta de verdade."""
        if self._falso is None or self.precisa_rehash(self._falso):
            self._falso = self.gerar_hash(secrets.token_urlsafe(16))
        return self._falso


def problemas(senha: str, email: str = "", nome: str = "") -> list[str]:
    """Lista vazia = senha aceita. As mensagens dizem o que fazer, não só o que está errado."""
    erros = []
    if len(senha) < MIN_SENHA:
        erros.append(f"use pelo menos {MIN_SENHA} caracteres (uma frase curta funciona bem)")
    if len(senha) > MAX_SENHA:
        erros.append(f"use no máximo {MAX_SENHA} caracteres")
    baixa = senha.lower()
    if baixa in vazadas() or len(set(baixa)) <= 2:
        erros.append("essa senha é comum ou repetitiva demais")
    partes = [email.split("@")[0].lower()] + [x.lower() for x in nome.split() if len(x) >= 4]
    if any(len(x) >= 4 and x in baixa for x in partes):
        erros.append("não use o seu nome ou e-mail na senha")
    return erros


def senha_provisoria() -> str:
    """16 caracteres aleatórios e legíveis (sem 0/O/1/l/I), em 4 grupos: mostrada uma vez, troca obrigatória."""
    alfabeto = "".join(c for c in string.ascii_letters + string.digits if c not in "0O1lI")
    return "-".join("".join(secrets.choice(alfabeto) for _ in range(4)) for _ in range(4))
