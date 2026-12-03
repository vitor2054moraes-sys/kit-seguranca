# Decisões, explicadas

Cada peça tem:
- a resposta curta;
- o porquê;
- a alternativa que ficou de fora;
- o limite honesto.

## Por que uma biblioteca, e por que os apps não dependem dela?
- **Origem:** a mesma segurança estava escrita duas vezes, nos dois apps do autor.
- **O que mudou na extração:**
  - nada de configuração global: quem usa passa os objetos (`Senhas(Parametros(...))`, `Totp("Meu App")`,
    `Roteador([...])`);
  - testes com os vetores oficiais, CI em quatro ambientes e documentação.
- **Por que os apps não dependem dela:** os dois são independentes por decisão do autor, e cada um continua com a sua
  cópia. Ligar os dois a uma biblioteca é uma decisão à parte, com a versão fixada.

## Cofre: por que DPAPI *ou* AES-GCM, e por que cada valor diz quem o cifrou?
- **DPAPI:** zero dependência e zero chave para administrar num app de Windows. A chave deriva da conta do usuário.
- **AES-256-GCM, fora do Windows:**
  - é cifra autenticada: alterar 1 bit faz a abertura falhar, em vez de devolver lixo;
  - nonce aleatório de 96 bits por mensagem;
  - "dado associado" amarrando o valor ao app;
  - a chave mestra vem de fora (variável de ambiente ou arquivo do secret, preenchidos pelo gerenciador de
    segredos/KMS).
- **Prefixo (`dpapi:…`, `aesgcm:…`):** trocar o cofre padrão não impede abrir o que já existe, e a migração pode ser
  aos poucos.
- **Falha fechada:** sem cofre disponível, `CofreIndisponivel`. Nada é gravado em claro "por enquanto".
- **Limite:** um programa malicioso rodando como o mesmo usuário do Windows pede a decifragem ao DPAPI. É a mesma
  fronteira do navegador.

## Senhas: por que scrypt?
- **SHA-256 é rápido demais:** uma GPU testa bilhões por segundo.
- **scrypt gasta memória de propósito** (N=2^17, r=8, p=1, o padrão da OWASP: ~128 MiB e ~0,3 s), e é memória que falta
  na GPU. E está na biblioteca padrão (`hashlib.scrypt`).
- **Alternativas:**
  - Argon2id é o primeiro da lista da OWASP, mas exige dependência;
  - bcrypt corta a senha em 72 bytes.
- **Os parâmetros ficam no hash:** dá para endurecer depois e refazer no próximo login (`precisa_rehash`).
- **`hash_falso`:** o login de quem não existe gasta o mesmo tempo, sem revelar quem tem conta.
- **Política NIST SP 800-63B:**
  - comprimento em vez de regras de composição;
  - recusa as mais vazadas e o nome/e-mail;
  - sem troca periódica.

## TOTP: o que vai além do básico?
- **Uso único:** o passo aceito é devolvido para ser guardado, e um código igual ou anterior não vale de novo.
- **Tolerância:** ±1 passo, conferindo os 3 sempre, em tempo igual.
- **Só dígitos ASCII:** `\d` aceitaria dígitos de outras escritas.
- **Vetores:** os oficiais da RFC 6238 nos testes (SHA-1, SHA-256, SHA-512).
- **Códigos de recuperação:** 120 bits; guardados como HMAC, porque com essa entropia o scrypt é desnecessário.

## Auditoria: por que HMAC encadeado, e o que a âncora resolve?
- **Cadeia:** cada registro carrega o HMAC do anterior. Mudar um exige refazer todos os seguintes, e isso exige a chave.
- **Por que HMAC:** com SHA-256 puro, quem mexe no banco recalcula a cadeia.
- **Âncora:** a cadeia sozinha não pega o apagamento do FIM (o que sobra é coerente). A âncora, selada e fora do banco,
  pega.
- **Numeração:** o armazenamento numera DENTRO da sua trava (`acrescentar(montar)`); no SQLite, `BEGIN IMMEDIATE`. Sem
  isso, duas escritas leem o mesmo "último". Um dos apps de origem achou exatamente essa corrida ao rodar no
  PostgreSQL.
- **Sem dado pessoal:** CPF, CNPJ e e-mail são recusados no detalhe (LGPD, defesa em profundidade).
- **Limite:** quem tem a chave refaz tudo. A proteção é contra quem mexe no armazenamento sem ela.

## QR code: por que não usar uma biblioteca?
- **Em produção, a biblioteca mantida é o padrão,** e o trade-off é assumido.
- **Por que esta existe:**
  - zero dependência na cadeia de suprimentos;
  - risco pequeno: o QR leva o `otpauth://`, que a tela também mostra em texto, então um defeito faz o celular não ler
    e nada vaza.
- **Conferência:** módulo a módulo contra a `segno`, em 560 combinações de versão, nível e máscara.
- **O risco de reinventar apareceu:** o vetor de referência antigo usava uma versão pequena demais para o texto, que era
  cortado em silêncio. A revisão achou; hoje a função recusa, e o vetor foi conferido.
