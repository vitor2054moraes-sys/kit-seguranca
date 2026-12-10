"""Limitador de tentativas: contra quem tenta adivinhar a senha (ou o código do 2º fator) pela tela de login.

Junta o que os dois apps de origem faziam, cada um com uma parte:
- **Conta ANTES de conferir:** `tentativa()` grava a tentativa, e só depois o app confere a senha. Pedidos ao mesmo
  tempo não passam todos antes de o primeiro erro ser contado, e quem está em espera nem chega ao scrypt.
- **Duas formas de contar:**
  - `Progressiva`: falhas SEGUIDAS. A partir de `maximo`, espera `base` (15 min), dobrando a cada nova falha até `teto`
    (24 h). O acerto zera. Com o padrão, um endereço consegue 11 senhas no 1º dia e 1 por dia depois disso;
  - `Janela`: no máximo `maximo` tentativas em `segundos` (janela deslizante). Para o endereço e o teto geral.
- **A chave é o que a regra junta:** `("conta", "endereco")` separa o atacante da dona da conta. Quem erra a senha de
  uma conta de um lugar não tranca a pessoa, que entra de outro.
- **Não revela quem tem conta:** o app chama `tentativa()` ANTES de procurar a conta, e o e-mail que não existe conta
  igual.
- **Sem dado pessoal no armazenamento:** e-mail e endereço viram HMAC com chave (LGPD). Sem a chave, o banco de
  tentativas não diz quem tentou nem de onde (são só ~4 bilhões de endereços IPv4: um SHA-256 puro se desfaria).
- **Recusada não conta:** martelar durante a espera não a estica (nem a da pessoa que errou de verdade).
- **Falha fechada:** valor faltando ou nome desconhecido é erro de programação (`ValueError`), não uma regra que
  some em silêncio.

Limite honesto: a regra por conta sem o endereço (100 por dia, o teto do NIST SP 800-63B), que barra o ataque
distribuído, também deixa quem tem MUITOS endereços pôr a conta em espera. Um atacante com um endereço só não consegue:
a espera dele cresce antes. É o preço de qualquer limite por conta, e a saída é o app oferecer a redefinição de senha
por e-mail, que termina chamando `acertou()`.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import sqlite3
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, Union

MINUTO, HORA, DIA = 60, 3600, 86400


class MuitasTentativas(Exception):
    """A tentativa foi RECUSADA (e não contou). `espere`: segundos até a próxima valer; `regra`: qual barrou (para o
    log; a mensagem é a mesma para todos)."""

    def __init__(self, espere: float, regra: str) -> None:
        self.espere = max(1, math.ceil(espere))
        self.regra = regra
        super().__init__(f"muitas tentativas; tente de novo em {self.quando}")

    @property
    def minutos(self) -> int:
        return math.ceil(self.espere / MINUTO)

    @property
    def quando(self) -> str:
        return f"{self.minutos} min" if self.minutos <= 90 else f"{math.ceil(self.espere / HORA)} h"


def _validar_por(por: Sequence[str]) -> tuple[str, ...]:
    if isinstance(por, str):                      # ("conta") é só um texto: viraria as letras c, o, n, t, a
        raise ValueError(f"`por` é uma tupla de nomes: ({por!r},), não {por!r}")
    por = tuple(por)
    if len(set(por)) != len(por) or not all(isinstance(n, str) and re.fullmatch(r"[a-z_]+", n) for n in por):
        raise ValueError("regra: `por` são nomes distintos, em minúsculas (ex.: ('conta', 'endereco'))")
    return por


@dataclass(frozen=True)
class Janela:
    """No máximo `maximo` tentativas em `segundos` (janela deslizante). `por=()` é uma contagem só, para todos."""
    por: tuple[str, ...]
    maximo: int
    segundos: float
    zera_no_acerto: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "por", _validar_por(self.por))
        if self.maximo < 1 or self.segundos <= 0:
            raise ValueError("janela: maximo ≥ 1 e segundos > 0")
        if self.zera_no_acerto and not self.por:
            raise ValueError("a janela geral não zera no acerto: qualquer login certo apagaria a contagem de todos")

    @property
    def nome(self) -> str:
        return "+".join(self.por) or "geral"

    @property
    def ident(self) -> str:
        return f"janela:{self.nome}:{float(self.segundos)!r}"


@dataclass(frozen=True)
class Progressiva:
    """Falhas SEGUIDAS da mesma chave: a partir de `maximo`, espera `base` segundos, dobrando a cada nova falha até
    `teto`. O acerto zera; `esquece` segundos sem nenhuma tentativa também (precisa ser maior que o `teto`, senão quem
    espera o teto ganharia a contagem zerada)."""
    por: tuple[str, ...]
    maximo: int = 5
    base: float = 15 * MINUTO
    teto: float = DIA
    esquece: float = 2 * DIA

    def __post_init__(self) -> None:
        object.__setattr__(self, "por", _validar_por(self.por))
        if not self.por:
            raise ValueError("a progressiva precisa de chave (por conta, por endereço…): geral trancaria todo mundo")
        if self.maximo < 1 or not 0 < self.base <= self.teto < self.esquece:
            raise ValueError("progressiva: maximo ≥ 1 e 0 < base ≤ teto < esquece")

    @property
    def nome(self) -> str:
        return "+".join(self.por)

    @property
    def ident(self) -> str:
        return f"progressiva:{self.nome}"

    def espera(self, falhas: int) -> float:
        """A espera depois de `falhas` falhas seguidas (0 antes de chegar ao `maximo`)."""
        if falhas < self.maximo:
            return 0.0
        return min(self.teto, self.base * 2 ** min(falhas - self.maximo, 40))     # 2**40: sem estouro de float


Regra = Union[Janela, Progressiva]

PADRAO_LOGIN: tuple[Regra, ...] = (
    Progressiva(("conta", "endereco"), maximo=5),                       # um lugar adivinhando a senha de uma conta
    # a mesma conta, de muitos lugares (ataque distribuído). Janela, e não progressiva: um endereço sozinho, preso na
    # regra de cima, faz no máximo 11 por dia e NUNCA chega aqui. Se chegasse, trancaria a dona com um atacante só
    Janela(("conta",), maximo=100, segundos=DIA, zera_no_acerto=True),
    Janela(("endereco",), maximo=100, segundos=10 * MINUTO),            # um lugar testando muitas contas
    Janela((), maximo=1000, segundos=MINUTO),                           # teto geral
)
# O código tem 6 dígitos e vale ±1 passo: cada chute acerta com chance 3 em 1 milhão. Sem limite, 1 milhão de chutes
# resolvem; com este, são 380 num ano. "conta" aqui é o id de quem já acertou a senha.
PADRAO_SEGUNDO_FATOR: tuple[Regra, ...] = (Progressiva(("conta",), maximo=10),)


# ------------------------------------------------------------------ armazenamento
Mudanca = dict[str, Union[tuple[dict, float], None]]        # chave → (estado, vence_em), ou None para apagar


class Armazem(Protocol):
    def atualizar(self, chaves: Sequence[str], agora: float, mudar: Callable[[dict[str, dict]], Mudanca]) -> None:
        """Sob UMA trava: lê o estado das `chaves`, chama `mudar(lidos)` e grava o que ela devolver. Se `mudar`
        levantar, nada é gravado. `vence_em` diz quando a linha deixa de importar: apagar as vencidas é só faxina (a
        lógica confere o tempo sozinha e não depende disso)."""


class ArmazemMemoria:
    """Para um processo só (e para os testes). Com vários processos ou servidores, o SQLite ou um armazém seu (o
    contrato é `atualizar`, com a mesma trava)."""

    def __init__(self) -> None:
        self._dados: dict[str, tuple[dict, float]] = {}
        self._trava = threading.Lock()
        self._faxina_em = -math.inf

    def atualizar(self, chaves: Sequence[str], agora: float, mudar: Callable[[dict[str, dict]], Mudanca]) -> None:
        with self._trava:
            if not 0 <= agora - self._faxina_em < MINUTO:       # no máximo uma faxina por minuto
                self._dados = {k: v for k, v in self._dados.items() if v[1] >= agora}
                self._faxina_em = agora
            lidos = {k: v[0] for k in chaves if (v := self._dados.get(k)) is not None and v[1] >= agora}
            for k, novo in mudar(lidos).items():
                if novo is None:
                    self._dados.pop(k, None)
                else:
                    self._dados[k] = novo

    def __len__(self) -> int:
        return len(self._dados)


class ArmazemSqlite:
    """SQLite da biblioteca padrão. `BEGIN IMMEDIATE` põe as tentativas em fila, entre processos também: duas nunca
    leem a mesma contagem. Guarda só o HMAC, o estado (números) e quando a linha vence; as vencidas saem na hora."""

    def __init__(self, caminho: str | Path, tabela: str = "tentativas") -> None:
        if not re.fullmatch(r"[a-z_]+", tabela):
            raise ValueError("nome de tabela inválido")
        self.caminho, self.tabela = str(caminho), tabela
        c = self._conexao()
        try:
            c.execute(f"CREATE TABLE IF NOT EXISTS {tabela} (chave TEXT PRIMARY KEY, estado TEXT NOT NULL,"
                      " vence_em REAL NOT NULL)")
            c.execute(f"CREATE INDEX IF NOT EXISTS {tabela}_vence ON {tabela}(vence_em)")
        finally:
            c.close()

    def _conexao(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.caminho, timeout=15, isolation_level=None)
        c.execute("PRAGMA journal_mode = WAL")
        # em WAL, NORMAL não corrompe o banco: numa queda de energia, perde no máximo as últimas tentativas (aceitável
        # para um contador), e cada login deixa de esperar o disco
        c.execute("PRAGMA synchronous = NORMAL")
        return c

    def atualizar(self, chaves: Sequence[str], agora: float, mudar: Callable[[dict[str, dict]], Mudanca]) -> None:
        t = self.tabela
        c = self._conexao()
        try:
            c.execute("BEGIN IMMEDIATE")
            c.execute(f"DELETE FROM {t} WHERE vence_em < ?", (agora,))
            lidos = {}
            if chaves:
                marcas = ",".join("?" * len(chaves))
                lidos = {k: json.loads(e) for k, e in c.execute(
                    f"SELECT chave, estado FROM {t} WHERE chave IN ({marcas})", list(chaves))}
            for k, novo in mudar(lidos).items():
                if novo is None:
                    c.execute(f"DELETE FROM {t} WHERE chave = ?", (k,))
                else:
                    c.execute(f"INSERT OR REPLACE INTO {t} VALUES (?, ?, ?)",
                              (k, json.dumps(novo[0], separators=(",", ":")), novo[1]))
            c.execute("COMMIT")
        except BaseException:
            if c.in_transaction:
                c.execute("ROLLBACK")
            raise
        finally:
            c.close()

    def linhas(self) -> int:
        c = self._conexao()
        try:
            return c.execute(f"SELECT COUNT(*) FROM {self.tabela}").fetchone()[0]
        finally:
            c.close()


# ------------------------------------------------------------------ o limitador
class Limitador:
    """`tentativa(conta=..., endereco=...)` antes de conferir; `acertou(...)` com os mesmos valores depois do login
    certo. Os nomes são os das regras (`por`); `escopo` separa usos que dividem o armazém (login, 2º fator, "esqueci a
    senha")."""

    def __init__(self, chave: bytes, armazem: Armazem, regras: Sequence[Regra] = PADRAO_LOGIN, escopo: str = "login",
                 relogio: Callable[[], float] = time.time) -> None:
        if len(chave) < 32:
            raise ValueError("a chave do limitador precisa de 32 bytes ou mais (secrets.token_bytes(32))")
        regras = tuple(regras)
        if not regras:
            raise ValueError("sem regra, o limitador não limita nada")
        if not all(isinstance(r, (Janela, Progressiva)) for r in regras):
            raise TypeError("as regras são Janela ou Progressiva")
        if len({r.ident for r in regras}) != len(regras):
            raise ValueError("regra repetida (mesmo tipo, mesmos nomes e, na janela, os mesmos segundos)")
        if not escopo:
            raise ValueError("escopo vazio")
        self._chave, self._armazem, self.regras, self.escopo = chave, armazem, regras, escopo
        self._relogio = relogio
        self.nomes = frozenset(n for r in regras for n in r.por)

    def _chaves(self, valores: dict[str, object]) -> list[tuple[Regra, str]]:
        faltando, sobrando = self.nomes - set(valores), set(valores) - self.nomes
        if faltando or sobrando:
            raise ValueError(f"o limitador espera exatamente {sorted(self.nomes)}"
                             f" (faltando: {sorted(faltando)}; a mais: {sorted(sobrando)})")
        if any(v is None for v in valores.values()):
            raise ValueError("valor None: passe um texto (endereço desconhecido também é um valor, ex.: '?')")
        normais = {n: str(v).strip().casefold() for n, v in valores.items()}    # " Maria@X " conta como "maria@x"
        saida = []
        for r in self.regras:
            msg = json.dumps([self.escopo, r.ident, [normais[n] for n in r.por]], ensure_ascii=False,
                             separators=(",", ":")).encode("utf-8")
            saida.append((r, hmac.new(self._chave, msg, hashlib.sha256).hexdigest()))
        return saida

    def tentativa(self, **valores: object) -> None:
        """Chame ANTES de conferir a senha e antes de procurar a conta. Conta a tentativa em todas as regras, ou
        levanta `MuitasTentativas` com a MAIOR espera entre as que barraram (e aí ela não conta em nenhuma)."""
        chaves = self._chaves(valores)
        agora = self._relogio()

        def mudar(lidos: dict[str, dict]) -> Mudanca:
            novos: Mudanca = {}
            barrou: tuple[float, str] | None = None
            for r, k in chaves:
                e = lidos.get(k, {})
                if isinstance(r, Janela):
                    m = sorted(x for x in e.get("m", []) if x > agora - r.segundos)
                    if len(m) >= r.maximo:
                        espere = m[-r.maximo] + r.segundos - agora           # quando a mais antiga que pesa sai
                    else:
                        espere, novos[k] = 0.0, ({"m": (m + [agora])[-r.maximo:]}, agora + r.segundos)
                else:
                    falhas, ultima, ate = e.get("f", 0), e.get("u", -math.inf), e.get("b", 0.0)
                    if agora - ultima > r.esquece:
                        falhas, ate = 0, 0.0
                    if agora < ate:
                        espere = ate - agora
                    else:
                        espere, falhas = 0.0, falhas + 1
                        novos[k] = ({"f": falhas, "u": agora, "b": agora + r.espera(falhas)}, agora + r.esquece)
                if espere > 0 and (barrou is None or espere > barrou[0]):
                    barrou = (espere, r.nome)
            if barrou:
                raise MuitasTentativas(*barrou)
            return novos

        self._armazem.atualizar([k for _, k in chaves], agora, mudar)

    def acertou(self, **valores: object) -> None:
        """Login certo (ou senha redefinida): zera as progressivas e as janelas com `zera_no_acerto`. As outras (o
        endereço, o teto geral) seguem contando: acertar a PRÓPRIA conta não pode limpar o placar de quem ataca."""
        chaves = [k for r, k in self._chaves(valores) if isinstance(r, Progressiva) or r.zera_no_acerto]
        if chaves:
            self._armazem.atualizar(chaves, self._relogio(), lambda _lidos: {k: None for k in chaves})
