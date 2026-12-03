"""Auditoria encadeada: só acrescenta (nunca altera nem apaga), e qualquer adulteração aparece.

Cada registro guarda o hash do anterior, e o próprio hash é `HMAC-SHA256(chave, campos + hash anterior)`:
- alterar, apagar ou inserir um registro no meio quebra a cadeia, e `verificar` diz onde;
- é HMAC, e não SHA-256 puro: com hash sem chave, quem mexe no banco recalcularia a cadeia inteira. Com HMAC precisa do
  segredo, que fica num cofre (ver `cofre`), não no banco.

ÂNCORA (fora do armazenamento): depois de cada registro, o (número, hash) do último vai para um arquivo SELADO com HMAC.
Isso pega o que a cadeia sozinha não pega: apagar o FIM (o que sobra continua coerente) ou a cadeia inteira. O banco
que termina antes da âncora foi adulterado. A âncora é um piso: se o app cair entre a gravação e a âncora, o banco
fica à frente, o que é aceito.

Limite honesto: quem tem a chave refaz tudo. A proteção é contra quem mexe no armazenamento SEM a chave (outra conta,
um backup restaurado, um disco copiado).

Sem dado pessoal: por padrão, o detalhe com cara de CPF, CNPJ ou e-mail é RECUSADO (defesa em profundidade, LGPD).
Numeração sem buraco nem repetição: o armazenamento chama `montar(ultimo)` DENTRO da sua trava (`acrescentar`).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import threading
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

ZERO = "0" * 64
PESSOAL_PADRAO = (
    re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b"),                 # CPF
    re.compile(r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b"),          # CNPJ
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),   # e-mail
)


class DadoPessoalNaAuditoria(ValueError):
    pass


@dataclass(frozen=True)
class Registro:
    seq: int
    em: str
    ator: str
    acao: str
    detalhe_json: str
    hash_anterior: str
    hash: str


class Armazem(Protocol):
    def acrescentar(self, montar: Callable[[Registro | None], Registro]) -> Registro:
        """Lê o último, monta o novo com `montar(ultimo)` e grava — tudo sob a mesma trava."""

    def todos(self) -> Iterator[Registro]: ...


class ArmazemMemoria:
    def __init__(self) -> None:
        self.registros: list[Registro] = []
        self._trava = threading.Lock()

    def acrescentar(self, montar: Callable[[Registro | None], Registro]) -> Registro:
        with self._trava:
            r = montar(self.registros[-1] if self.registros else None)
            self.registros.append(r)
            return r

    def todos(self) -> Iterator[Registro]:
        return iter(list(self.registros))


class ArmazemSqlite:
    """SQLite da biblioteca padrão. `BEGIN IMMEDIATE` põe as escritas em fila (entre processos também): duas escritas
    nunca leem o mesmo "último"."""

    def __init__(self, caminho: str | Path, tabela: str = "auditoria") -> None:
        if not re.fullmatch(r"[a-z_]+", tabela):
            raise ValueError("nome de tabela inválido")
        self.caminho, self.tabela = str(caminho), tabela
        c = self._conexao()                     # `with sqlite3.connect()` faz COMMIT mas NÃO fecha: fechar à mão
        try:
            c.execute(f"CREATE TABLE IF NOT EXISTS {tabela} (seq INTEGER PRIMARY KEY, em TEXT NOT NULL, ator TEXT NOT NULL,"
                      " acao TEXT NOT NULL, detalhe_json TEXT NOT NULL, hash_anterior TEXT NOT NULL, hash TEXT NOT NULL)")
        finally:
            c.close()

    def _conexao(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.caminho, timeout=15, isolation_level=None)
        c.execute("PRAGMA journal_mode = WAL")
        return c

    def acrescentar(self, montar: Callable[[Registro | None], Registro]) -> Registro:
        c = self._conexao()
        try:
            c.execute("BEGIN IMMEDIATE")
            linha = c.execute(f"SELECT seq, em, ator, acao, detalhe_json, hash_anterior, hash FROM {self.tabela} "
                              "ORDER BY seq DESC LIMIT 1").fetchone()
            r = montar(Registro(*linha) if linha else None)
            c.execute(f"INSERT INTO {self.tabela} VALUES (?, ?, ?, ?, ?, ?, ?)",
                      (r.seq, r.em, r.ator, r.acao, r.detalhe_json, r.hash_anterior, r.hash))
            c.execute("COMMIT")
            return r
        except BaseException:
            if c.in_transaction:
                c.execute("ROLLBACK")
            raise
        finally:
            c.close()

    def todos(self) -> Iterator[Registro]:
        c = self._conexao()
        try:
            linhas = c.execute(f"SELECT seq, em, ator, acao, detalhe_json, hash_anterior, hash FROM {self.tabela} "
                               "ORDER BY seq").fetchall()
        finally:
            c.close()
        return (Registro(*x) for x in linhas)


def _canon(campos: list) -> bytes:
    return json.dumps(campos, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _agora() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


class Auditoria:
    def __init__(self, chave: bytes, armazem: Armazem, ancora: str | Path | None = None,
                 pessoal: Sequence[re.Pattern] = PESSOAL_PADRAO, relogio: Callable[[], str] = _agora) -> None:
        if len(chave) < 32:
            raise ValueError("a chave da auditoria precisa de 32 bytes ou mais (secrets.token_bytes(32))")
        self._chave, self.armazem = chave, armazem
        self.ancora = Path(ancora) if ancora else None
        self._pessoal, self._relogio = tuple(pessoal), relogio
        self._trava_ancora = threading.Lock()

    def _hash(self, seq: int, em: str, ator: str, acao: str, detalhe_json: str, anterior: str) -> str:
        return hmac.new(self._chave, _canon([seq, em, ator, acao, detalhe_json, anterior]), hashlib.sha256).hexdigest()

    def _selo(self, seq: int, h: str) -> str:
        return hmac.new(self._chave, f"ancora|{seq}|{h}".encode(), hashlib.sha256).hexdigest()

    def registrar(self, ator: str, acao: str, detalhe: dict | None = None) -> Registro:
        detalhe_json = json.dumps(detalhe or {}, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if any(p.search(detalhe_json) for p in self._pessoal):
            raise DadoPessoalNaAuditoria("o detalhe da auditoria não pode ter dado pessoal (CPF, CNPJ, e-mail)")

        def montar(ultimo: Registro | None) -> Registro:
            seq = ultimo.seq + 1 if ultimo else 1
            anterior = ultimo.hash if ultimo else ZERO
            em = self._relogio()
            return Registro(seq, em, ator, acao, detalhe_json, anterior,
                            self._hash(seq, em, ator, acao, detalhe_json, anterior))

        r = self.armazem.acrescentar(montar)
        self._gravar_ancora(r.seq, r.hash)
        return r

    # ---------------------------------------------------------------- âncora
    def _gravar_ancora(self, seq: int, h: str) -> None:
        if self.ancora is None:
            return
        with self._trava_ancora:
            atual = self._ler_ancora()
            if atual and atual[0] >= seq:            # outra escrita já gravou uma mais nova
                return
            self.ancora.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.ancora.with_suffix(".tmp")
            tmp.write_text(json.dumps({"seq": seq, "hash": h, "selo": self._selo(seq, h)}), encoding="utf-8")
            tmp.replace(self.ancora)

    def _ler_ancora(self) -> tuple[int, str] | None:
        if self.ancora is None or not self.ancora.exists():
            return None
        d = json.loads(self.ancora.read_text(encoding="utf-8"))
        if not hmac.compare_digest(d["selo"], self._selo(d["seq"], d["hash"])):
            raise ValueError("âncora adulterada")
        return d["seq"], d["hash"]

    # ---------------------------------------------------------------- verificar
    def verificar(self) -> dict:
        """{'ok', 'total', 'quebra_em' (o número do 1º registro que não confere), 'motivo'}."""
        anterior, esperado, total, hashes = ZERO, 1, 0, {}
        for r in self.armazem.todos():
            total += 1
            if r.seq != esperado:
                return {"ok": False, "total": total, "quebra_em": esperado, "motivo": "registro faltando"}
            if r.hash_anterior != anterior:
                return {"ok": False, "total": total, "quebra_em": r.seq, "motivo": "elo com o anterior quebrado"}
            if not hmac.compare_digest(r.hash, self._hash(r.seq, r.em, r.ator, r.acao, r.detalhe_json, r.hash_anterior)):
                return {"ok": False, "total": total, "quebra_em": r.seq, "motivo": "registro alterado"}
            hashes[r.seq] = r.hash
            anterior, esperado = r.hash, esperado + 1
        try:
            ancora = self._ler_ancora()
        except (ValueError, OSError, KeyError):
            return {"ok": False, "total": total, "quebra_em": None, "motivo": "âncora adulterada ou ilegível"}
        if ancora is None:
            if total and self.ancora is not None:
                return {"ok": False, "total": total, "quebra_em": None, "motivo": "âncora ausente"}
        else:
            seq_a, hash_a = ancora
            if seq_a > total:
                return {"ok": False, "total": total, "quebra_em": total + 1,
                        "motivo": f"fim da cadeia faltando (a âncora diz {seq_a} registros)"}
            if not hmac.compare_digest(hashes.get(seq_a, ""), hash_a):
                return {"ok": False, "total": total, "quebra_em": seq_a, "motivo": "a cadeia não bate com a âncora"}
        return {"ok": True, "total": total, "quebra_em": None, "motivo": None}
