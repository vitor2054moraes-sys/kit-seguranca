# kit-seguranca

**Security building blocks for Python apps that hold personal data: a vault (DPAPI or AES-256-GCM), scrypt passwords,
TOTP two-factor authentication, a brute-force attempt limiter, an HMAC-chained audit log, a blind index for lookups
without plaintext, and a QR code generator. No required dependencies.**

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
| `cofre` (vault) | Encrypts secrets with **DPAPI** (Windows) or **AES-256-GCM** (Linux/cloud) | Each value says who encrypted it, so switching vaults never strands old data. **Per-value context** (`clientes/<id>/nome`): copied to another row, it won't decrypt. The master key comes from a secrets manager. Fails closed: no vault, no write. |
| `senhas` (passwords) | **scrypt** hashing (OWASP parameters) and a NIST SP 800-63B password policy | Parameters live inside the hash, so it can be hardened later. `hash_falso` keeps logins from revealing which accounts exist. Rejects the 5,000 most leaked passwords. |
| `totp` | Two-factor codes (RFC 6238), compatible with authenticator apps | **Single use** (the same code never works twice); ASCII digits only; 120-bit recovery codes stored as HMACs. |
| `segundo_fator` (second factor) | The whole **second-factor** flow: enrollment, login with the app code or a **recovery code**, replacing the codes, reset | Only active once confirmed; single use under one lock (no race); 10 consecutive errors lock the TOTP and only recovery gets in; seed encrypted and bound to the account; only HMACs in storage. |
| `limitador` (limiter) | Attempt limiting against **brute force**, for login and the second factor | Counts **before** checking (no race; a waiting attacker never even reaches scrypt). Doubling waits on the account + address pair, so the owner still gets in from elsewhere. Windows per account, per address and global. Only HMACs in storage. |
| `auditoria` (audit log) | Append-only log, **chained with HMAC** | An **anchor** outside the database catches even deletion of the chain's tail. Numbering happens inside the lock (no race). Rejects anything that looks like a CPF, CNPJ or e-mail. |
| `indice` (index) | **Blind index**: find a record by e-mail or CPF without storing it in plaintext | Keyed HMAC (a plain SHA-256 of a CPF is reversed in seconds); normalization (`529.982.247-25` = `52998224725`); one context per field; `•••.•••.•••-25` masking. |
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

## How the database stays protected
Whoever copies the database file (or a backup) takes no personal data with it. Each column gets the protection its use
calls for:

| In the database | Protection | Module |
|---|---|---|
| name, e-mail, CPF (Brazilian taxpayer ID), 2FA secret | encrypted and **bound to their row and column** (DPAPI or AES-256-GCM) | `cofre` |
| e-mail and CPF for **lookups** | blind index: an HMAC whose key lives outside the database | `indice` |
| password | scrypt hash (can be checked, never reversed), itself encrypted and bound | `senhas` + `cofre` |
| CPF in listings | `•••.•••.•••-25` | `indice` |
| who did what | chained audit trail, ids only | `auditoria` |

```python
from kit_seguranca import indice
cpf = indice.IndiceCego(index_key, "cpf", indice.normalizar_documento)   # key: 32 bytes, from the vault
cpf.indice("529.982.247-25") == cpf.indice("52998224725")    # True: WHERE cpf_indice = ? finds it, no plaintext CPF
```

| If someone... | What happens |
|---|---|
| copies the database or a backup | they get ciphertext, hashes and HMACs |
| tries to reverse the index by testing all ~10^9 CPFs | they can't: without the HMAC key there is nothing to compute |
| also takes the key file | the keys are encrypted by the vault (the Windows account, or the master key from the secrets manager) |
| edits or deletes the audit trail | `verificar()` points to where; the anchor even catches a deleted tail |
| can write to the database and copies one customer's encrypted name to another | it won't decrypt: each value is encrypted under the context `clientes/<id>/<column>` |
| writes the hash of a password they know into another customer's row | they can't log in: the hash is encrypted and bound to its row too |
| swaps the index of two customers | the lookup refuses: the decrypted e-mail doesn't match the row's index |

**The proof:** the example [exemplos/banco_protegido.py](exemplos/banco_protegido.py) builds a SQLite customer table,
and a test reads the **raw file** (WAL included) looking for the name, e-mail, CPF, password and 2FA secret, as text, hex
and base64. Nothing shows up. Two controls prove the scan would catch them: a plaintext database and a "vault" that only
base64-encodes both fail.

**Out of scope:**
- disk encryption (BitLocker, LUKS) and database server permissions belong to the infrastructure;
- against SQL injection, parameterized queries (`?`), as in the example;
- whoever controls the running app can open the vault, just like the app itself.

**What the database still reveals:**
- that two records share an e-mail or CPF (the index is deterministic; that's what makes lookups work);
- the last 2 digits of the CPF and the rough length of each value.

**The limits:**
- lookups are equality only;
- someone who can **write** to the database can still delete a row or roll a whole row back to an old backup: the
  context binds a value to its row and column, not to its version.

## Against brute force
The `limitador` sits in front of the login. It counts the attempt **before** the password is checked, and anyone who has
to wait never reaches scrypt.

```python
from kit_seguranca import limitador
limit = limitador.Limitador(key, limitador.ArmazemSqlite("attempts.db"))   # key: 32 bytes, from the vault

def log_in(email, password, address):
    try:
        limit.tentativa(conta=email, endereco=address)    # BEFORE looking the account up
    except limitador.MuitasTentativas as e:
        return 429, str(e)                                 # "too many attempts; try again in 15 min" (in Portuguese)
    ...                                                    # check the password (hash_falso if there's no such account)
    limit.acertou(conta=email, endereco=address)           # only on a successful login
```

| Default rule (`PADRAO_LOGIN`) | Against | Effect |
|---|---|---|
| account + address: 5 consecutive failures, then a 15-minute wait that doubles up to 24 h | one place guessing one account's password | 11 guesses on day one, then 1 a day |
| account: 100 a day (the NIST SP 800-63B ceiling) | one account, from many places | a distributed attack stops too |
| address: 100 per 10 min | one place trying many accounts | attempt 101 waits for the oldest to leave the window |
| global: 1000 per minute | everyone together | a ceiling against mass attacks (size it to the app) |

- **The owner gets in from elsewhere:** the wait belongs to the account + address pair. The example simulates 30 days
  of attack, and she logs in at the end.
- **It doesn't reveal which accounts exist:** an e-mail with no account is counted the same way and gets the same
  answer.
- **Second factor:** `PADRAO_SEGUNDO_FATOR` (10 consecutive failures, then the same doubling wait). A year of guessing
  yields 380 attempts: under a 0.12% chance of hitting the code. With no limit, the million codes run out.
- **No personal data:** e-mails and addresses become HMACs, and the test reads the raw file.
- **A refused attempt doesn't count:** hammering during the wait doesn't extend it.

The complete, runnable example: [exemplos/forca_bruta.py](exemplos/forca_bruta.py).

## Second factor and recovery codes
`segundo_fator` puts the `totp` pieces into the whole flow: enrollment, login with the app code **or** a recovery
code, replacing the codes, and "I lost my phone". It uses the same storage as the `limitador` (memory or SQLite) and the
`cofre` for the seed.

```python
from kit_seguranca import cofre, limitador, segundo_fator, totp
fator = segundo_fator.SegundoFator(key, limitador.ArmazemSqlite("factors.db", "fatores"), my_vault,
                                   totp.Totp("My App"))       # my_vault: a cofre.Roteador

enrollment = fator.iniciar(account_id)              # enrollment.uri becomes the QR (qrcode.svg_data_uri)
codes = fator.confirmar(account_id, "123456")       # only active after a correct code; the 10 codes show ONCE
...
fator.conferir(account_id, code)                    # after the password: "totp", "recuperacao" or None
fator.restantes(account_id)                         # warn when few are left
fator.novos_codigos(account_id)                     # the old ones stop working
fator.zerar(account_id)                             # lost everything: only after checking identity outside the app
```

- **Only active once confirmed:** someone who scanned the QR wrong is not locked out.
- **Single use, under one lock:** the accepted TOTP step and the used recovery code are stored. Twenty requests at the
  same time with the same code: only one gets through (tested in memory and in SQLite).
- **Slow guessing doesn't work:** after 10 **consecutive** errors the app code stops working and only a recovery code
  gets in. In front of it, the `limitador` with `PADRAO_SEGUNDO_FATOR` makes the attacker wait.
- **Nothing in clear in storage:** the account becomes an HMAC, the seed is encrypted and bound to the account (copied to
  another row, it won't open), and the recovery codes are keyed HMACs. The test reads the raw file.

## Design decisions
[docs/decisoes.md](docs/decisoes.md) (Portuguese) explains each choice, the alternative left out and the honest limit.
Among them: why scrypt and not SHA-256, why an HMAC chain and not a plain log, what the anchor solves, why a blind index and not
SHA-256 or a fully encrypted database, why an attempt is counted before the password is checked (and why the
per-account rule is a window rather than a doubling wait), and why an in-house QR code (with the trade-off
acknowledged).

## Tests
- **TOTP:** the official RFC 6238 vectors (SHA-1, SHA-256, SHA-512).
- **Audit log:** every kind of tampering (edit, delete in the middle, delete the tail, delete everything, wrong key,
  edited anchor) and six concurrent writers.
- **QR code:** a reference vector checked against `segno`.
- **Database:** the raw file holds no personal data; the controls prove the scan would find it.
- **Limiter:**
  - a year of attack on a simulated clock, against the login and against the second factor;
  - 20 simultaneous attempts from two "processes" sharing one file: exactly 5 get through;
  - the raw file holds no e-mail or address;
  - a third-party store that never deletes anything, to prove the logic doesn't depend on cleanup.
- **Vault:** the real DPAPI on Windows and AES-GCM wherever `cryptography` is installed.
- **CI:** Linux (Python 3.11, 3.12 and 3.13) and Windows, with the package building.

## Honest limits
- DPAPI protects against another account or another computer, not against a program running as the same user.
- Whoever holds the audit key can rebuild the chain. The protection is against tampering without it.
- The QR code is an in-house implementation; in production, a maintained library is the default.
- **Limiter:**
  - an attacker with MANY addresses can put an account on hold (100 a day). That's the price of any per-account limit;
    an attacker with a single address can't;
  - behind a proxy, the app must pass the client's real address (trust `X-Forwarded-For` only from your own proxy).
    Otherwise everyone looks like the same address;
  - the in-memory store is for a single process; with several processes or servers, use SQLite or your own store.
- Version 0.5.0 and not on PyPI: the API may still change.

## License
[MIT](LICENSE). The leaked-password list (`dados/senhas_comuns.txt`) comes from SecLists, also MIT (the notice is in the
file itself).

## About
A personal project, extracted and generalized with AI assistance (Claude Code) as a pair programmer. The decisions and
tests are documented.
