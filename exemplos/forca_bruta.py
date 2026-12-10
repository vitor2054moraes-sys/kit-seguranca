"""Exemplo: o limitador de tentativas na frente do login, contra quem tenta adivinhar a senha.

    python exemplos/forca_bruta.py

Simula 30 dias de ataque em menos de um segundo (o relógio é de mentira; o resto é o de verdade: SQLite, scrypt, HMAC).
Roda em qualquer sistema e não precisa de nenhuma dependência.
"""
from __future__ import annotations

import secrets
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from kit_seguranca import limitador, senhas  # noqa: E402
from kit_seguranca.limitador import DIA, MuitasTentativas  # noqa: E402


class Relogio:
    t = 1_800_000_000.0

    def __call__(self) -> float:
        return self.t


def principal() -> None:
    pasta = Path(tempfile.mkdtemp(prefix="kit-forca-bruta-"))
    relogio = Relogio()
    limite = limitador.Limitador(secrets.token_bytes(32), limitador.ArmazemSqlite(pasta / "tentativas.db"),
                                 limitador.PADRAO_LOGIN, relogio=relogio)
    s = senhas.Senhas(senhas.Parametros(n=2 ** 14))      # mais leve só para o exemplo; o padrão é o da OWASP (2^17)
    contas = {"maria@example.com": s.gerar_hash("girassol azul no telhado")}

    def entrar(email: str, senha: str, endereco: str) -> str:
        try:
            limite.tentativa(conta=email, endereco=endereco)       # ANTES de procurar a conta e de rodar o scrypt
        except MuitasTentativas as e:
            return f"429 {e}"
        guardado = contas.get(email) or s.hash_falso()             # conta inexistente gasta o mesmo tempo
        if email in contas and s.verificar(senha, guardado):
            limite.acertou(conta=email, endereco=endereco)
            return "entrou"
        return "e-mail ou senha incorretos"

    # 1) um endereço atacando uma conta, tentando de novo assim que a espera acaba
    inicio, horas = relogio.t, []
    while relogio.t - inicio < 30 * DIA:
        try:
            limite.tentativa(conta="maria@example.com", endereco="203.0.113.7")
            horas.append((relogio.t - inicio) / 3600)
        except MuitasTentativas as e:
            relogio.t += e.espere
    print(f"um endereço contra uma conta: {sum(h < 24 for h in horas)} senhas no 1º dia, {len(horas)} em 30 dias")

    # 2) depois de 30 dias de ataque, a dona entra de outro lugar (a espera é do par conta + endereço do atacante)
    entrar("maria@example.com", "123456789012", "203.0.113.7")        # o chute do dia, que a espera acabou de liberar
    print("a dona, de outro endereço:", entrar("maria@example.com", "girassol azul no telhado", "198.51.100.20"))
    print("o atacante, logo depois:", entrar("maria@example.com", "123456789012", "203.0.113.7"))

    # 3) e-mail sem conta: as mesmas respostas, na mesma tentativa (não revela quem tem conta)
    respostas = [entrar("nao.existe@example.com", "chute qualquer 1", "192.0.2.50") for _ in range(6)]
    print("e-mail sem conta, 6ª tentativa:", respostas[-1])

    # 4) muitos endereços contra a mesma conta: a regra por conta (100 por dia) barra o ataque distribuído
    for i in range(100):
        limite.tentativa(conta="ana@example.com", endereco=f"10.0.{i}.1")     # 100 chutes, um de cada endereço
    print("101º endereço contra a mesma conta:", entrar("ana@example.com", "chute 101 da lista", "203.0.113.200"))

    # 5) o arquivo de tentativas não diz quem tentou, nem de onde
    cru = b"".join(p.read_bytes() for p in pasta.iterdir() if p.is_file())
    achados = [x for x in (b"maria", b"ana@", b"example.com", b"203.0.113", b"198.51.100") if x in cru]
    print("e-mails ou endereços no arquivo de tentativas:", achados or "nenhum")


if __name__ == "__main__":
    principal()
