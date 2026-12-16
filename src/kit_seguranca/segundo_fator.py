"""Segundo fator completo: cadastro, login com o código do aplicativo OU um código de recuperação, troca dos códigos e
"perdi o celular". Junta as peças do `totp` (o código, o QR e o código de recuperação) no fluxo que o app de advocacia
usa, sem depender de banco nenhum (o armazém é o mesmo contrato do `limitador`).

1. **Cadastro:** `iniciar(conta)` gera a semente e o endereço do QR. O fator só passa a valer em `confirmar(conta,
   código)`, com um código certo do aplicativo: quem escaneou errado não fica trancado do lado de fora. A confirmação
   devolve os códigos de recuperação, em claro SÓ nessa hora (mostre uma vez e peça para guardar).
2. **Login:** senha certa → `conferir(conta, código)` → `"totp"`, `"recuperacao"` ou `None`.
   - **Uso único:** o passo do TOTP aceito fica gravado (o mesmo código, ou um anterior, não vale de novo) e o código
     de recuperação usado é marcado. Os dois sob UMA trava: dois pedidos com o mesmo código, só um passa.
   - **Chute aos poucos não funciona:** com `bloqueio_totp` erros SEGUIDOS (10), o código do aplicativo para de valer
     e só o de recuperação entra. O acerto zera a contagem. Use também o `Limitador` com `PADRAO_SEGUNDO_FATOR` na
     frente (este bloqueio é a segunda linha: o limitador espera, este exige o código de recuperação).
3. **Perdi o celular:** um código de recuperação entra uma vez (e o app deve avisar a pessoa e oferecer cadastrar de
   novo); ou alguém com autoridade confere a identidade fora do sistema e chama `zerar(conta)`.

O que fica guardado, por conta: a semente CIFRADA pelo cofre (amarrada à conta: copiar a de uma conta para outra não
abre), o último passo aceito, a contagem de erros e os códigos de recuperação como HMAC com chave (120 bits de entropia
dispensam o scrypt). A conta vira HMAC também: o armazém não diz de quem é cada linha.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol
import time

from . import totp as _totp
from .limitador import Armazem

CODIGOS_RECUPERACAO = 10
BLOQUEIO_TOTP = 10


class CofreTexto(Protocol):
    """O que o segundo fator precisa do cofre (o `cofre.Roteador` já é assim)."""

    def proteger_texto(self, texto: str, contexto: str | bytes = b"") -> str: ...

    def abrir_texto(self, guardado: str, contexto: str | bytes = b"") -> str: ...


@dataclass(frozen=True)
class Cadastro:
    """Para a tela de cadastro: `uri` vira o QR (`qrcode.svg_data_uri`); `segredo` é para digitar à mão."""
    segredo: str
    uri: str


class SegundoFator:
    def __init__(self, chave: bytes, armazem: Armazem, cofre: CofreTexto, gerador: _totp.Totp, *,
                 escopo: str = "segundo-fator", codigos: int = CODIGOS_RECUPERACAO,
                 bloqueio_totp: int = BLOQUEIO_TOTP, relogio: Callable[[], float] = time.time) -> None:
        if len(chave) < 32:
            raise ValueError("a chave do segundo fator precisa de 32 bytes ou mais (secrets.token_bytes(32))")
        if not 5 <= codigos <= 20:
            raise ValueError("códigos de recuperação: de 5 a 20")
        if bloqueio_totp < 3:
            raise ValueError("bloqueio_totp: 3 ou mais (menos que isso tranca quem só digitou errado)")
        if not escopo:
            raise ValueError("escopo vazio")
        self._chave, self._armazem, self._cofre, self.totp = chave, armazem, cofre, gerador
        self.escopo, self.codigos, self.bloqueio_totp, self._relogio = escopo, codigos, bloqueio_totp, relogio

    # ------------------------------------------------------------------ chaves e guarda
    def _hmac(self, tipo: str, valor: str) -> str:
        msg = json.dumps([self.escopo, tipo, valor], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return hmac.new(self._chave, msg, hashlib.sha256).hexdigest()

    def _linha(self, conta: str) -> str:
        if not isinstance(conta, str) or not conta.strip():
            raise ValueError("conta: o identificador da conta (texto não vazio)")
        return self._hmac("conta", conta.strip().casefold())

    def _contexto(self, linha: str) -> str:
        return f"kit-seguranca:{self.escopo}:{linha}"        # a semente só abre na linha (conta) onde foi guardada

    def _rec(self, codigo: str) -> str:
        return self._hmac("recuperacao", codigo)

    def _mudar(self, conta: str, mudar: Callable[[dict], tuple[dict | None, object]]):
        """Lê o estado da conta, chama `mudar(estado)` → (novo estado ou None para apagar, resposta) sob a trava."""
        linha = self._linha(conta)
        saida: list = []

        def aplicar(lidos: dict[str, dict]):
            novo, resposta = mudar(dict(lidos.get(linha, {})))
            saida.append(resposta)
            if novo is None:
                return {linha: None} if linha in lidos else {}
            return {linha: (novo, math.inf)}

        self._armazem.atualizar([linha], self._relogio(), aplicar)
        return saida[0]

    def _novos_codigos(self) -> tuple[list[str], dict[str, None]]:
        novos = [_totp.novo_codigo_recuperacao() for _ in range(self.codigos)]
        return novos, {self._rec(_totp.normalizar_recuperacao(c)): None for c in novos}

    # ------------------------------------------------------------------ estado
    def ativo(self, conta: str) -> bool:
        return bool(self._mudar(conta, lambda e: (e or None, bool(e.get("confirmado")))))

    def restantes(self, conta: str) -> int:
        """Códigos de recuperação ainda não usados (avise quando ficarem poucos)."""
        return self._mudar(conta, lambda e: (e or None, sum(1 for v in e.get("rec", {}).values() if v is None)))

    # ------------------------------------------------------------------ cadastro
    def iniciar(self, conta: str, rotulo: str | None = None) -> Cadastro:
        """Semente nova; troca um cadastro ainda não confirmado. Com o fator ativo: ValueError (trocar = zerar antes,
        depois de conferir a identidade)."""
        linha = self._linha(conta)
        segredo = _totp.novo_segredo()

        def mudar(e):
            if e.get("confirmado"):
                raise ValueError("o segundo fator já está ativo nesta conta")
            return {"s": self._cofre.proteger_texto(segredo, self._contexto(linha)), "p": None, "f": 0,
                    "confirmado": False, "rec": {}}, None

        self._mudar(conta, mudar)
        return Cadastro(segredo, self.totp.uri(segredo, rotulo if rotulo is not None else conta))

    def confirmar(self, conta: str, codigo: str) -> list[str] | None:
        """Código certo do aplicativo → o fator passa a valer e saem os códigos de recuperação (em claro só aqui).
        Errado, sem cadastro ou já confirmado → None."""
        linha = self._linha(conta)
        agora = self._relogio()

        def mudar(e):
            if not e or e.get("confirmado"):
                return e or None, None
            passo = self.totp.verificar(self._cofre.abrir_texto(e["s"], self._contexto(linha)), codigo, agora, e["p"])
            if passo is None:
                return e, None
            novos, guardados = self._novos_codigos()
            return {**e, "p": passo, "f": 0, "confirmado": True, "rec": guardados}, novos

        return self._mudar(conta, mudar)

    # ------------------------------------------------------------------ login
    def conferir(self, conta: str, codigo: str) -> str | None:
        """`"totp"`, `"recuperacao"` ou `None`. Chame só DEPOIS da senha certa. O aceito já fica gravado (não vale
        de novo). Errou: soma um erro; com `bloqueio_totp` erros seguidos só o código de recuperação entra."""
        linha = self._linha(conta)
        agora = self._relogio()
        informado = re.sub(r"\s", "", codigo or "")

        def mudar(e):
            if not e or not e.get("confirmado"):
                return e or None, None
            aceito, novo = None, dict(e)
            if re.fullmatch(f"[0-9]{{{self.totp.digitos}}}", informado):
                if e["f"] < self.bloqueio_totp:
                    segredo = self._cofre.abrir_texto(e["s"], self._contexto(linha))
                    passo = self.totp.verificar(segredo, informado, agora, e["p"])
                    if passo is not None:
                        aceito, novo["p"] = "totp", passo
            else:
                normal = _totp.normalizar_recuperacao(codigo)
                if normal is not None:
                    rec = dict(e["rec"])
                    h = self._rec(normal)
                    if h in rec and rec[h] is None:
                        rec[h] = agora
                        aceito, novo["rec"] = "recuperacao", rec
            novo["f"] = 0 if aceito else e["f"] + 1
            return novo, aceito

        return self._mudar(conta, mudar)

    def totp_bloqueado(self, conta: str) -> bool:
        """O código do aplicativo parou de valer (erros seguidos demais): a tela pede o de recuperação."""
        return bool(self._mudar(conta, lambda e: (e or None, bool(e) and e.get("f", 0) >= self.bloqueio_totp)))

    # ------------------------------------------------------------------ manutenção
    def novos_codigos(self, conta: str) -> list[str]:
        """Troca TODOS os códigos de recuperação (os antigos deixam de valer). Peça a senha e um código antes de
        chamar. Sem fator ativo: ValueError."""
        def mudar(e):
            if not e.get("confirmado"):
                raise ValueError("o segundo fator não está ativo nesta conta")
            novos, guardados = self._novos_codigos()
            return {**e, "rec": guardados}, novos

        return self._mudar(conta, mudar)

    def zerar(self, conta: str) -> bool:
        """Apaga o fator e os códigos (no próximo login a pessoa cadastra de novo). Só depois de conferir a
        identidade fora do sistema. True = havia fator."""
        return bool(self._mudar(conta, lambda e: (None, bool(e))))
