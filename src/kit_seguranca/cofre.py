"""Cofre: cifra segredos (texto) e bytes com implementações TROCÁVEIS, e cada valor diz quem o cifrou.

Implementações:
- `CofreDpapi` (Windows): o DPAPI do sistema (CryptProtectData), sem dependência. A chave deriva da conta do usuário do
  Windows: o dado copiado para outro computador ou aberto por outra conta não abre. NÃO protege contra um programa
  malicioso rodando como o próprio usuário (esse pode pedir a decifragem): é a fronteira do navegador e do Gerenciador
  de Credenciais.
- `CofreAesGcm` (Linux, contêiner, nuvem): AES-256-GCM, cifra AUTENTICADA (alterar 1 bit faz a abertura falhar), com
  uma chave mestra de 32 bytes que não fica junto dos dados. Na nuvem, ela vem do gerenciador de segredos/KMS
  (`chave_mestra_do_ambiente`). Usa a biblioteca `cryptography` (extra opcional `aesgcm`).

`Roteador` junta as duas:
- cifra com a padrão;
- abre qualquer valor pelo nome que ele carrega (`dpapi:…`, `aesgcm:…`). Assim, trocar a padrão não impede abrir o que
  já existe;
- sem implementação disponível, RECUSA (`CofreIndisponivel`): nada é gravado sem cifra.

CONTEXTO (opcional, por chamada): amarra o valor ao lugar dele, como `"clientes/<id>/nome"`.
- No AES-GCM, entra no dado associado; no DPAPI, na entropia. Ele não é gravado: quem abre informa de novo.
- Assim, o nome cifrado de um cliente, copiado para a linha de outro, NÃO abre (`DadoRecusado`).
- Sem contexto, nada muda: o que já foi cifrado continua abrindo.
- Um cofre que não aceita contexto RECUSA a chamada com contexto, em vez de ignorá-lo.

Formatos:
- texto: `"<nome>:<base64>"`;
- bytes: `b"KIT1" + nome + b":" + dados`.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import inspect
import os
import secrets
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Protocol

CABECALHO = b"KIT1"
DADO_ASSOCIADO_PADRAO = b"kit-seguranca/v1"


class CofreIndisponivel(RuntimeError):
    """A implementação pedida não funciona aqui (sem Windows para o DPAPI, sem chave ou sem `cryptography`)."""


class DadoRecusado(ValueError):
    """O valor não abre: foi alterado, é de outra chave ou conta, ou de outro CONTEXTO (outra linha ou coluna)."""


class _DpapiRecusou(OSError, DadoRecusado):
    """O DPAPI recusou. Continua sendo `OSError` (como antes) e passa a ser também `DadoRecusado`."""


class Cofre(Protocol):
    nome: str

    def proteger(self, dados: bytes, contexto: bytes = b"") -> bytes: ...

    def abrir(self, dados: bytes, contexto: bytes = b"") -> bytes: ...


def _como_bytes(contexto: str | bytes) -> bytes:
    return contexto.encode("utf-8") if isinstance(contexto, str) else bytes(contexto)


def _amarrar(base: bytes, contexto: str | bytes) -> bytes:
    """Dado associado (ou entropia) da chamada: o do app, um separador e o contexto. Sem contexto, só o do app, igual
    a antes. O separador não aparece no do app (`_sem_nulo`), então duas combinações nunca dão os mesmos bytes."""
    contexto = _como_bytes(contexto)
    return base + b"\x00" + contexto if contexto else base


def _sem_nulo(base: bytes, nome: str) -> bytes:
    if b"\x00" in base:
        raise ValueError(f"{nome} não pode ter o byte nulo (ele separa o contexto)")
    return base


# ------------------------------------------------------------------ DPAPI (Windows)
class CofreDpapi:
    nome = "dpapi"

    def __init__(self, entropia: bytes = DADO_ASSOCIADO_PADRAO, descricao: str = "kit-seguranca") -> None:
        """`entropia` amarra o dado a ESTE app: outro programa da mesma conta, com DPAPI, precisa conhecê-la."""
        if sys.platform != "win32":
            raise CofreIndisponivel("o DPAPI só existe no Windows: use CofreAesGcm com uma chave mestra")
        from ctypes import wintypes

        class _Blob(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

        self._Blob, self._entropia, self._descricao = _Blob, _sem_nulo(entropia, "a entropia"), descricao
        self._crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        for f in (self._crypt32.CryptProtectData, self._crypt32.CryptUnprotectData):
            f.restype = wintypes.BOOL
        self._crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(_Blob), wintypes.LPCWSTR, ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p,
            wintypes.DWORD, ctypes.POINTER(_Blob)]
        self._crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p,
            wintypes.DWORD, ctypes.POINTER(_Blob)]
        self._kernel32.LocalFree.argtypes = [ctypes.c_void_p]

    def _blob(self, dados: bytes):
        buf = (ctypes.c_ubyte * max(1, len(dados))).from_buffer_copy(dados or b"\0")
        return self._Blob(len(dados), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))), buf

    def _chamar(self, cifrar: bool, dados: bytes, contexto: bytes) -> bytes:
        entrada, _b1 = self._blob(dados)
        entropia, _b2 = self._blob(_amarrar(self._entropia, contexto))
        saida = self._Blob()
        sem_interface = 0x01  # CRYPTPROTECT_UI_FORBIDDEN
        if cifrar:
            ok = self._crypt32.CryptProtectData(ctypes.byref(entrada), self._descricao, ctypes.byref(entropia), None,
                                                None, sem_interface, ctypes.byref(saida))
        else:
            ok = self._crypt32.CryptUnprotectData(ctypes.byref(entrada), None, ctypes.byref(entropia), None, None,
                                                  sem_interface, ctypes.byref(saida))
        if not ok:
            raise _DpapiRecusou(ctypes.get_last_error(),
                                "DPAPI recusou (outro usuário/computador, outro contexto ou dado corrompido)")
        try:
            return ctypes.string_at(saida.pbData, saida.cbData)
        finally:
            self._kernel32.LocalFree(ctypes.cast(saida.pbData, ctypes.c_void_p))

    def proteger(self, dados: bytes, contexto: bytes = b"") -> bytes:
        return self._chamar(True, dados, contexto)

    def abrir(self, dados: bytes, contexto: bytes = b"") -> bytes:
        return self._chamar(False, dados, contexto)


# ------------------------------------------------------------------ AES-256-GCM (Linux, nuvem)
class CofreAesGcm:
    """Formato: versão (1 byte) + impressão da chave (4 bytes) + nonce aleatório (12 bytes) + texto cifrado com a tag.
    A impressão (SHA-256 da chave) só serve para dizer "chave errada" em vez de um erro genérico."""
    nome = "aesgcm"
    VERSAO = b"\x01"

    def __init__(self, chave: bytes, dado_associado: bytes = DADO_ASSOCIADO_PADRAO) -> None:
        if len(chave) != 32:
            raise CofreIndisponivel("a chave do AES-256-GCM precisa ter 32 bytes")
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as e:  # pragma: no cover - depende do ambiente
            raise CofreIndisponivel("CofreAesGcm precisa da biblioteca cryptography (pip install kit-seguranca[aesgcm])") from e
        self._aes, self._associado = AESGCM(chave), _sem_nulo(dado_associado, "o dado associado")
        self._impressao = hashlib.sha256(chave).digest()[:4]

    def proteger(self, dados: bytes, contexto: bytes = b"") -> bytes:
        nonce = secrets.token_bytes(12)          # 96 bits aleatórios por mensagem: a mesma chave+nonce nunca se repete
        cifrado = self._aes.encrypt(nonce, dados, _amarrar(self._associado, contexto))
        return self.VERSAO + self._impressao + nonce + cifrado

    def abrir(self, dados: bytes, contexto: bytes = b"") -> bytes:
        if dados[:1] != self.VERSAO or len(dados) < 1 + 4 + 12 + 16:
            raise ValueError("dado do CofreAesGcm em formato desconhecido")
        if dados[1:5] != self._impressao:
            raise DadoRecusado("este dado foi cifrado com OUTRA chave")
        from cryptography.exceptions import InvalidTag
        try:
            return self._aes.decrypt(dados[5:17], dados[17:], _amarrar(self._associado, contexto))
        except InvalidTag as e:
            raise DadoRecusado("dado alterado, corrompido ou de outro contexto (a autenticação do AES-GCM falhou)") from e


def chave_mestra_do_ambiente(variavel: str = "KIT_CHAVE_MESTRA", variavel_arquivo: str = "KIT_CHAVE_MESTRA_ARQUIVO") -> bytes:
    """A chave mestra (base64 de 32 bytes) da variável de ambiente ou do arquivo que ela aponta (o "secret" montado
    pelo Docker/Kubernetes ou entregue pelo gerenciador de segredos)."""
    texto = os.environ.get(variavel)
    arquivo = os.environ.get(variavel_arquivo)
    if not texto and arquivo:
        texto = Path(arquivo).read_text(encoding="ascii").strip()
    if not texto:
        raise CofreIndisponivel(f"defina {variavel} (base64 de 32 bytes) ou {variavel_arquivo}")
    try:
        return base64.b64decode(texto, validate=True)
    except ValueError as e:                     # binascii.Error e texto não ASCII (ambos ValueError)
        raise CofreIndisponivel(f"{variavel} não é base64 válido") from e


def nova_chave_mestra() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


# ------------------------------------------------------------------ roteador (cifra com a padrão, abre com a do valor)
class Roteador:
    def __init__(self, cofres: Iterable[Cofre], padrao: str) -> None:
        self.cofres = {c.nome: c for c in cofres}
        if padrao not in self.cofres:
            raise CofreIndisponivel(f"o cofre padrão {padrao!r} não está entre os disponíveis")
        for nome in self.cofres:
            if not nome.isalnum():
                raise ValueError("o nome de um cofre só pode ter letras e números")
        self.padrao = padrao
        self._com_contexto = {n for n, c in self.cofres.items()
                              if "contexto" in inspect.signature(c.proteger).parameters
                              and "contexto" in inspect.signature(c.abrir).parameters}

    def _usar(self, nome: str, metodo: str, dados: bytes, contexto: str | bytes) -> bytes:
        c, ctx = self._cofre(nome), _como_bytes(contexto)
        if not ctx:
            return getattr(c, metodo)(dados)
        if nome not in self._com_contexto:            # ignorar o contexto seria falhar ABERTO: recusa
            raise CofreIndisponivel(f"o cofre {nome!r} não aceita contexto")
        return getattr(c, metodo)(dados, contexto=ctx)

    def _cofre(self, nome: str) -> Cofre:
        if nome not in self.cofres:
            raise CofreIndisponivel(f"o valor foi cifrado pelo cofre {nome!r}, que não está disponível aqui")
        return self.cofres[nome]

    def proteger(self, dados: bytes, contexto: str | bytes = b"") -> bytes:
        return CABECALHO + self.padrao.encode("ascii") + b":" + self._usar(self.padrao, "proteger", dados, contexto)

    def abrir(self, dados: bytes, contexto: str | bytes = b"") -> bytes:
        if not dados.startswith(CABECALHO):
            raise ValueError("dado sem o cabeçalho do cofre")
        nome, sep, resto = dados[len(CABECALHO):].partition(b":")
        if not sep:
            raise ValueError("dado do cofre em formato desconhecido")
        return self._usar(nome.decode("ascii"), "abrir", resto, contexto)

    def proteger_texto(self, texto: str, contexto: str | bytes = b"") -> str:
        cifrado = self._usar(self.padrao, "proteger", texto.encode("utf-8"), contexto)
        return f"{self.padrao}:" + base64.b64encode(cifrado).decode("ascii")

    def abrir_texto(self, guardado: str, contexto: str | bytes = b"") -> str:
        nome, sep, corpo = guardado.partition(":")
        if not sep:
            raise ValueError("valor do cofre em formato desconhecido")
        return self._usar(nome, "abrir", base64.b64decode(corpo), contexto).decode("utf-8")

    def protegido(self, guardado: str | None) -> bool:
        return bool(guardado) and ":" in guardado and guardado.split(":", 1)[0] in self.cofres


def padrao_do_sistema(dado_associado: bytes = DADO_ASSOCIADO_PADRAO, variavel: str = "KIT_CHAVE_MESTRA") -> Roteador:
    """DPAPI no Windows (e o AES-GCM também, se houver chave); fora do Windows, o AES-GCM com a chave do ambiente."""
    cofres: list[Cofre] = []
    if sys.platform == "win32":
        cofres.append(CofreDpapi(dado_associado))
    try:
        cofres.append(CofreAesGcm(chave_mestra_do_ambiente(variavel, variavel + "_ARQUIVO"), dado_associado))
    except CofreIndisponivel:
        if not cofres:
            raise
    return Roteador(cofres, padrao=cofres[0].nome)
