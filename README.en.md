# kit-seguranca

**Security building blocks for Python apps that hold personal data: a vault (DPAPI or AES-256-GCM), scrypt passwords,
TOTP two-factor authentication, an HMAC-chained audit log and a QR code generator. No required dependencies.**

[![CI](https://github.com/vitor2054moraes-sys/kit-seguranca/actions/workflows/ci.yml/badge.svg)](https://github.com/vitor2054moraes-sys/kit-seguranca/actions/workflows/ci.yml)
![Python 3.11 to 3.13](https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)
![No dependencies](https://img.shields.io/badge/dependencies-none%20required-2E7D32)

🇧🇷 [Leia em português](README.md) · The code and its messages are in Portuguese.

## Why it exists
- **Origin:** extracted from two of the author's apps,
  [app-analise-grafica](https://github.com/vitor2054moraes-sys/app-analise-grafica) and
  [app-escritorio-advocacia](https://github.com/vitor2054moraes-sys/app-escritorio-advocacia), which had the same security
  code written twice.
- **What changed in the extraction:**
  - it is generalized: no global configuration, everything passed in;
  - it is tested against the official test vectors;
  - it runs on Linux and Windows.
- **A showcase:** both apps stay independent, each with its own copy.

## The pieces
| Module | What it does | Beyond the basics |
|---|---|---|
| `cofre` (vault) | Encrypts secrets with **DPAPI** (Windows) or **AES-256-GCM** (Linux/cloud) | Each value says who encrypted it, so switching vaults never strands old data. The master key comes from a secrets manager. Fails closed: no vault, no write. |
| `senhas` (passwords) | **scrypt** hashing (OWASP parameters) and a NIST SP 800-63B password policy | Parameters live inside the hash, so it can be hardened later. `hash_falso` keeps logins from revealing which accounts exist. Rejects the 5,000 most leaked passwords. |
| `totp` | Two-factor codes (RFC 6238), compatible with authenticator apps | **Single use** (the same code never works twice); ASCII digits only; 120-bit recovery codes stored as HMACs. |
| `auditoria` (audit log) | Append-only log, **chained with HMAC** | An **anchor** outside the database catches even deletion of the chain's tail. Numbering happens inside the lock (no race). Rejects anything that looks like a CPF, CNPJ or e-mail. |
| `qrcode` | Pure-Python QR codes (ISO/IEC 18004) for `otpauth://` URIs | Checked against `segno` in 560 combinations; an SVG `data:` image that passes a strict CSP. |

## In 30 seconds
```python
from kit_seguranca import auditoria, cofre, qrcode, senhas, totp
import secrets

vault = cofre.padrao_do_sistema()               # DPAPI on Windows; AES-GCM with KIT_CHAVE_MESTRA elsewhere
passwords = senhas.Senhas()                      # scrypt N=2^17, r=8, p=1
two_factor = totp.Totp("My App")
log = auditoria.Auditoria(secrets.token_bytes(32), auditoria.ArmazemSqlite("audit.db"), ancora="audit.anchor")

hash_ = passwords.gerar_hash("sunflower on the blue roof")
secret = totp.novo_segredo()
stored = vault.proteger_texto(secret)            # "dpapi:…" or "aesgcm:…" — goes to the database
svg = qrcode.svg_data_uri(two_factor.uri(secret, "maria"))
step = two_factor.verificar(vault.abrir_texto(stored), "123456", instante=1_700_000_000)
log.registrar("user:1", "login", {"second_factor": step is not None})
print(log.verificar())                           # {'ok': True, 'total': 1, ...}
```
A complete, runnable example: [exemplos/fluxo_de_login.py](exemplos/fluxo_de_login.py).

## Design decisions
[docs/decisoes.md](docs/decisoes.md) (Portuguese) explains each choice, the alternative left out and the honest limit.
Among them: why scrypt and not SHA-256, why an HMAC chain and not a plain log, what the anchor solves, and why an in-house
QR code (with the trade-off acknowledged).

## Tests
- **TOTP:** the official RFC 6238 vectors (SHA-1, SHA-256, SHA-512).
- **Audit log:** every kind of tampering (edit, delete in the middle, delete the tail, delete everything, wrong key,
  edited anchor) and six concurrent writers.
- **QR code:** a reference vector checked against `segno`.
- **Vault:** the real DPAPI on Windows and AES-GCM wherever `cryptography` is installed.
- **CI:** Linux (Python 3.11, 3.12 and 3.13) and Windows, with the package building.

## Honest limits
- DPAPI protects against another account or another computer, not against a program running as the same user.
- Whoever holds the audit key can rebuild the chain. The protection is against tampering without it.
- The QR code is an in-house implementation; in production, a maintained library is the default.
- Version 0.1.0 and not on PyPI: the API may still change.

## About
A personal project, extracted and generalized with AI assistance (Claude Code) as a pair programmer. The decisions and
tests are documented.
