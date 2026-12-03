# kit-seguranca

**Peças de segurança para apps Python que guardam dados pessoais: cofre (DPAPI ou AES-256-GCM), senhas com scrypt,
segundo fator TOTP, auditoria encadeada por HMAC e QR code. Sem dependência obrigatória.**

[![CI](https://github.com/vitor2054moraes-sys/kit-seguranca/actions/workflows/ci.yml/badge.svg)](https://github.com/vitor2054moraes-sys/kit-seguranca/actions/workflows/ci.yml)
![Python 3.11 a 3.13](https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)
![Sem dependências](https://img.shields.io/badge/depend%C3%AAncias-nenhuma%20obrigat%C3%B3ria-2E7D32)

🇺🇸 [Read in English](README.en.md)

## Por que existe
- **Origem:** extraída de dois apps do autor, o [app-analise-grafica](https://github.com/vitor2054moraes-sys/app-analise-grafica)
  e o [app-escritorio-advocacia](https://github.com/vitor2054moraes-sys/app-escritorio-advocacia), que tinham a mesma
  segurança escrita duas vezes.
- **O que mudou na extração:**
  - é generalizada: sem configuração global, tudo por parâmetro;
  - é testada contra os vetores oficiais;
  - roda em Linux e Windows.
- **Vitrine:** os dois apps continuam independentes, cada um com a sua cópia.

## As peças
| Módulo | O que faz | O que vai além do básico |
|---|---|---|
| `cofre` | Cifra segredos com o **DPAPI** (Windows) ou **AES-256-GCM** (Linux/nuvem) | Cada valor diz quem o cifrou: trocar o cofre não impede abrir o antigo. Chave mestra do gerenciador de segredos. Falha fechada: sem cofre, recusa. |
| `senhas` | Hash **scrypt** (parâmetros da OWASP) e política de senha (NIST SP 800-63B) | Parâmetros no próprio hash (endurece depois); `hash_falso` para o login não revelar quem tem conta; recusa as 5000 mais vazadas. |
| `totp` | Segundo fator (RFC 6238), compatível com os aplicativos autenticadores | De **uso único** (o mesmo código não vale duas vezes); só dígitos ASCII; códigos de recuperação de 120 bits guardados como HMAC. |
| `auditoria` | Registro só de acréscimo, **encadeado por HMAC** | **Âncora** fora do banco que pega até o apagamento do fim; numeração dentro da trava (sem corrida); recusa CPF, CNPJ e e-mail no detalhe. |
| `qrcode` | QR code em Python puro (ISO/IEC 18004) para o `otpauth://` | Conferido contra a `segno` em 560 combinações; SVG em `data:` que passa numa CSP restrita. |

## Em 30 segundos
```python
from kit_seguranca import auditoria, cofre, qrcode, senhas, totp
import secrets

meu_cofre = cofre.padrao_do_sistema()           # DPAPI no Windows; AES-GCM com KIT_CHAVE_MESTRA fora dele
s = senhas.Senhas()                              # scrypt N=2^17, r=8, p=1
dois_fatores = totp.Totp("Meu App")
trilha = auditoria.Auditoria(secrets.token_bytes(32), auditoria.ArmazemSqlite("auditoria.db"),
                             ancora="auditoria.ancora")

assert senhas.problemas("senha123")              # recusada: curta
hash_ = s.gerar_hash("girassol azul no telhado")
segredo = totp.novo_segredo()
guardado = meu_cofre.proteger_texto(segredo)     # "dpapi:…" ou "aesgcm:…" — vai para o banco
svg = qrcode.svg_data_uri(dois_fatores.uri(segredo, "maria"))

# no login: senha, depois o código do aplicativo (de uso único)
ok = s.verificar("girassol azul no telhado", hash_)
passo = dois_fatores.verificar(meu_cofre.abrir_texto(guardado), "123456", instante=1_700_000_000)
trilha.registrar("usuario:1", "login", {"segundo_fator": passo is not None})
print(trilha.verificar())                        # {'ok': True, 'total': 1, ...}
```
O exemplo completo, que roda: [exemplos/fluxo_de_login.py](exemplos/fluxo_de_login.py).

## Decisões
O porquê de cada escolha, a alternativa que ficou de fora e o limite honesto estão em
[docs/decisoes.md](docs/decisoes.md). Entre elas: por que scrypt e não SHA-256; por que HMAC encadeado e não um log
comum; o que a âncora resolve; por que um QR próprio, com o trade-off reconhecido.

## Testes
```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```
- **TOTP:** os vetores oficiais da RFC 6238 (SHA-1, SHA-256, SHA-512).
- **Auditoria:** cada tipo de adulteração (alterar, apagar no meio, apagar o fim, apagar tudo, chave errada, âncora
  mexida) e seis escritas ao mesmo tempo.
- **QR:** um vetor conferido com a `segno`.
- **Cofre:** o DPAPI de verdade no Windows e o AES-GCM onde há `cryptography`.
- **CI:** Linux (Python 3.11, 3.12, 3.13) e Windows, com o pacote montando.

## Instalar
```bash
python -m pip install "kit-seguranca @ git+https://github.com/vitor2054moraes-sys/kit-seguranca"          # sem dependência
python -m pip install "kit-seguranca[aesgcm] @ git+https://github.com/vitor2054moraes-sys/kit-seguranca"  # + AES-GCM (cryptography)
```

## Limites honestos
- O DPAPI protege contra outra conta e outro computador, não contra um programa rodando como o próprio usuário.
- Na auditoria, quem tem a chave refaz a cadeia. A proteção é contra quem mexe no armazenamento sem ela.
- O QR é uma implementação própria; em produção, o padrão é a biblioteca mantida. O porquê está em `docs/decisoes.md`.
- Versão 0.1.0, fora do PyPI: a API ainda pode mudar.

## Sobre
Projeto pessoal, extraído e generalizado com apoio de IA (Claude Code) como par de programação. As decisões e os
testes estão documentados.
