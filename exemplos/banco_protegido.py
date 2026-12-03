"""Exemplo: um cadastro de clientes em SQLite cujo ARQUIVO não entrega nenhum dado pessoal a quem o copiar.

    python exemplos/banco_protegido.py

Cada coluna recebe a proteção que o uso dela pede:

| Coluna | O que guarda | Para quê |
|---|---|---|
| id | um UUID aleatório, escolhido ANTES de gravar | não ser sequencial; entra no contexto de cada cifra |
| nome_cifrado, email_cifrado, cpf_cifrado | o valor cifrado pelo `cofre`, amarrado à linha e à coluna | mostrar quando precisa |
| email_indice, cpf_indice | o índice cego (HMAC, ver `indice`) | buscar e barrar repetido sem o valor em claro |
| cpf_mascarado | "•••.•••.•••-25" | listar sem abrir o cofre |
| senha_hash_cifrado | o hash scrypt (`senhas`), cifrado e amarrado também | só conferir: nunca volta a ser senha |
| totp_cifrado | o segredo do 2º fator, cifrado e amarrado | o servidor precisa dele para conferir o código |

Amarrar = cifrar com o contexto `"clientes/<id>/<coluna>"` (ver `cofre`). Contra quem pode ESCREVER no banco:
- o nome cifrado de um cliente, copiado para a linha de outro, não abre;
- o hash da senha vai cifrado porque calcular um scrypt não pede chave nenhuma. Sem cifra, quem escreve no banco
  gravaria na linha de outro cliente o hash de uma senha que ele conhece, e entraria como esse cliente.

As chaves do índice e da auditoria ficam FORA do banco, num arquivo que o próprio cofre cifra. Na vida real, ficam no
gerenciador de segredos. Quem leva só o banco não tem com o que testar CPFs contra o índice.

No fim, o exemplo varre os arquivos crus (o banco, o WAL e o resto da pasta) atrás dos dados cadastrados, em texto,
hex ou base64.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import sqlite3
import sys
import tempfile
import uuid
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from kit_seguranca import auditoria, cofre, indice, senhas, totp  # noqa: E402

ESQUEMA = """
CREATE TABLE IF NOT EXISTS clientes (
    id            TEXT PRIMARY KEY,
    nome_cifrado  TEXT NOT NULL,
    email_cifrado TEXT NOT NULL,
    email_indice  TEXT NOT NULL UNIQUE,
    cpf_cifrado   TEXT NOT NULL,
    cpf_indice    TEXT NOT NULL UNIQUE,
    cpf_mascarado TEXT NOT NULL,
    senha_hash_cifrado TEXT NOT NULL,
    totp_cifrado  TEXT NOT NULL
)"""

# a coluna vem desta lista fixa, nunca de quem chama (o valor da busca vai sempre como parâmetro "?")
_BUSCA = {coluna: "SELECT id, nome_cifrado, email_cifrado, email_indice, cpf_mascarado FROM clientes "
                  f"WHERE {coluna} = ?" for coluna in ("email_indice", "cpf_indice")}


class Chaves(NamedTuple):
    indice: bytes
    auditoria: bytes


def chaves_do_arquivo(caminho: Path, meu_cofre: cofre.Roteador) -> Chaves:
    """Cria (na primeira vez) e lê as chaves, guardadas cifradas pelo cofre num arquivo separado do banco."""
    if not caminho.exists():
        novas = {"indice": secrets.token_bytes(32).hex(), "auditoria": secrets.token_bytes(32).hex()}
        caminho.write_text(meu_cofre.proteger_texto(json.dumps(novas), contexto="exemplo/chaves"), encoding="ascii")
    dados = json.loads(meu_cofre.abrir_texto(caminho.read_text(encoding="ascii"), contexto="exemplo/chaves"))
    return Chaves(bytes.fromhex(dados["indice"]), bytes.fromhex(dados["auditoria"]))


class Clientes:
    def __init__(self, banco: Path, meu_cofre: cofre.Roteador, chaves: Chaves, s: senhas.Senhas | None = None,
                 ancora: Path | None = None) -> None:
        self._banco, self._cofre, self._senhas = str(banco), meu_cofre, s or senhas.Senhas()
        self._email = indice.IndiceCego(chaves.indice, "email", indice.normalizar_email)
        self._cpf = indice.IndiceCego(chaves.indice, "cpf", indice.normalizar_documento)
        with self._conexao() as c:
            c.execute(ESQUEMA)
        self.trilha = auditoria.Auditoria(chaves.auditoria, auditoria.ArmazemSqlite(banco), ancora=ancora)

    @contextmanager
    def _conexao(self) -> Iterator[sqlite3.Connection]:
        c = sqlite3.connect(self._banco, timeout=15)
        try:
            with c:                                          # COMMIT no fim, ROLLBACK se der erro
                yield c
        finally:
            c.close()

    def _cifrar(self, id_: str, coluna: str, valor: str) -> str:
        return self._cofre.proteger_texto(valor, contexto=f"clientes/{id_}/{coluna}")

    def _abrir(self, id_: str, coluna: str, guardado: str) -> str:
        """Só abre na linha e na coluna em que foi cifrado; fora delas, `cofre.DadoRecusado`."""
        return self._cofre.abrir_texto(guardado, contexto=f"clientes/{id_}/{coluna}")

    def cadastrar(self, nome: str, email: str, cpf: str, senha: str) -> tuple[str, str]:
        """Devolve o id e o segredo do 2º fator (mostrado UMA vez, no QR; no banco ele só fica cifrado)."""
        if erros := senhas.problemas(senha, email, nome):
            raise ValueError("; ".join(erros))
        if len(indice.normalizar_documento(cpf)) != 11:
            raise ValueError("o CPF precisa de 11 dígitos")
        id_, segredo = str(uuid.uuid4()), totp.novo_segredo()     # o id vem antes: ele faz parte do contexto
        linha = (id_, self._cifrar(id_, "nome", nome.strip()),
                 self._cifrar(id_, "email", indice.normalizar_email(email)), self._email.indice(email),
                 self._cifrar(id_, "cpf", indice.normalizar_documento(cpf)), self._cpf.indice(cpf),
                 indice.mascarar_documento(cpf), self._cifrar(id_, "senha", self._senhas.gerar_hash(senha)),
                 self._cifrar(id_, "totp", segredo))
        try:
            with self._conexao() as c:
                c.execute("INSERT INTO clientes (id, nome_cifrado, email_cifrado, email_indice, cpf_cifrado, cpf_indice,"
                          " cpf_mascarado, senha_hash_cifrado, totp_cifrado) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", linha)
        except sqlite3.IntegrityError as e:              # o UNIQUE do índice barra o repetido sem saber o valor
            raise ValueError("já existe um cliente com este e-mail ou CPF") from e
        self.trilha.registrar("sistema", "cliente.cadastrado", {"cliente": id_})      # só o id, nunca o dado pessoal
        return id_, segredo

    def buscar_por_email(self, email: str) -> dict | None:
        return self._buscar("email_indice", self._email.indice(email))

    def buscar_por_cpf(self, cpf: str) -> dict | None:
        return self._buscar("cpf_indice", self._cpf.indice(cpf))

    def _buscar(self, coluna: str, valor_indice: str) -> dict | None:
        with self._conexao() as c:
            linha = c.execute(_BUSCA[coluna], (valor_indice,)).fetchone()
        if linha is None:
            return None
        id_, nome_cifrado, email_cifrado, email_indice, cpf_mascarado = linha
        email = self._abrir(id_, "email", email_cifrado)
        if not self._email.confere(email, email_indice):  # o índice (que não é cifrado) é mesmo desta linha?
            raise cofre.DadoRecusado(f"cliente {id_}: o índice do e-mail não confere com o e-mail da linha (trocado?)")
        return {"id": id_, "nome": self._abrir(id_, "nome", nome_cifrado), "email": email, "cpf": cpf_mascarado}

    def entrar(self, email: str, senha: str) -> str | None:
        """Só a senha (o 2º fator está em `fluxo_de_login.py`). E-mail inexistente gasta o mesmo tempo de um errado."""
        with self._conexao() as c:
            linha = c.execute("SELECT id, senha_hash_cifrado FROM clientes WHERE email_indice = ?",
                              (self._email.indice(email),)).fetchone()
        guardado = self._abrir(linha[0], "senha", linha[1]) if linha else self._senhas.hash_falso()
        ok = self._senhas.verificar(senha, guardado) and linha is not None
        self.trilha.registrar(f"cliente:{linha[0]}" if ok else "anonimo", "login.ok" if ok else "login.falhou")
        return linha[0] if ok else None


def _formas_sem_cifra(valor: str) -> set[bytes]:
    """Como o valor aparece se NÃO foi cifrado: texto (UTF-8/UTF-16, as do SQLite), hex ou base64.
    Codificar não é cifrar: um "cofre" que só passasse o texto para base64 também tem que ser pego."""
    b = valor.encode("utf-8")
    formas = {valor.encode(cod) for cod in ("utf-8", "utf-16-le", "utf-16-be")} | {b.hex().encode(), b.hex().upper().encode()}
    for k in range(3):                         # base64 em qualquer alinhamento dentro de um texto maior
        b64 = base64.b64encode(b"\0" * k + b)
        trecho = b64[-(-4 * k // 3):8 * (k + len(b)) // 6]           # só os caracteres que vêm inteiros do valor
        if len(trecho) >= 8:
            formas |= {trecho, trecho.translate(bytes.maketrans(b"+/", b"-_"))}
    return formas


def procurar_em_claro(pasta: Path, valores: Iterable[str]) -> list[str]:
    """Os `valores` que aparecem sem cifra em algum arquivo da pasta (o banco, o WAL e o resto)."""
    crus = b"".join(p.read_bytes() for p in sorted(pasta.iterdir()) if p.is_file())
    return [v for v in valores if any(f in crus for f in _formas_sem_cifra(v))]


def principal() -> None:
    pasta = Path(tempfile.mkdtemp(prefix="kit-banco-"))
    if sys.platform != "win32" and not os.environ.get("KIT_CHAVE_MESTRA"):
        os.environ["KIT_CHAVE_MESTRA"] = cofre.nova_chave_mestra()     # só no exemplo: na vida real, do gerenciador de segredos
    meu_cofre = cofre.padrao_do_sistema(dado_associado=b"exemplo-banco/v1")
    chaves = chaves_do_arquivo(pasta / "chaves.cifradas", meu_cofre)
    clientes = Clientes(pasta / "clientes.db", meu_cofre, chaves,
                        senhas.Senhas(senhas.Parametros(n=2 ** 14)),   # mais leve só para o exemplo
                        ancora=pasta / "auditoria.ancora")

    senha = "girassol azul no telhado"
    id_, segredo = clientes.cadastrar("Maria Exemplo", "Maria.Exemplo@example.com", "529.982.247-25", senha)
    print("busca pelo e-mail:", clientes.buscar_por_email("  maria.exemplo@EXAMPLE.com "))
    print("busca pelo CPF:", clientes.buscar_por_cpf("52998224725"))
    print("login:", clientes.entrar("maria.exemplo@example.com", senha) == id_,
          "| senha errada:", clientes.entrar("maria.exemplo@example.com", "outra senha qualquer"))

    procurados = ["Maria Exemplo", "maria.exemplo@example.com", "529.982.247-25", "52998224725", senha, segredo]
    print("arquivos:", ", ".join(sorted(p.name for p in pasta.iterdir())))
    print("em claro nos arquivos:", procurar_em_claro(pasta, procurados) or "nada")
    print("auditoria:", clientes.trilha.verificar())


if __name__ == "__main__":
    principal()
