"""kit-seguranca: peças de segurança para apps que guardam dados pessoais (LGPD), sem dependência obrigatória.

- `cofre`: cifra com DPAPI (Windows) ou AES-256-GCM (Linux/nuvem); cada valor diz quem o cifrou e pode ser amarrado
  ao seu lugar (contexto: linha e coluna).
- `senhas`: scrypt com os parâmetros da OWASP e política de senha (NIST SP 800-63B).
- `totp`: o segundo fator (RFC 6238), de uso único, com códigos de recuperação.
- `auditoria`: registro só de acréscimo, encadeado por HMAC, com âncora fora do banco.
- `indice`: índice cego (HMAC com chave) para buscar por e-mail ou CPF sem guardá-los em claro.
- `qrcode`: QR code em Python puro (ISO/IEC 18004) para o `otpauth://` do segundo fator.
"""
__version__ = "0.3.1"
