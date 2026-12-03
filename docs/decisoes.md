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
- **Contexto por chamada** (`proteger_texto(valor, contexto="clientes/<id>/nome")`):
  - no AES-GCM, entra no dado associado; no DPAPI, na entropia. Não é gravado: quem abre informa de novo;
  - o valor só abre no lugar em que foi cifrado, então copiar o cifrado para outra linha não adianta;
  - o separador é o byte nulo, e o dado associado do app não pode tê-lo: duas combinações nunca dão os mesmos bytes;
  - sem contexto, os bytes são os de antes, e o que já foi cifrado continua abrindo;
  - um cofre que não aceita contexto RECUSA a chamada com contexto. Ignorar seria falhar aberto.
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

## Banco: por que índice cego, e o que fica de fora?
- **Cada coluna, a proteção do seu uso:**
  - o que se **mostra** (nome, e-mail, CPF) vai cifrado;
  - o que se **busca** (e-mail, CPF) ganha também um índice cego;
  - o que só se **confere** (senha) vira hash scrypt.
- **Por que HMAC no índice, e não SHA-256:**
  - um CPF tem ~10^9 possibilidades, e o SHA-256 de todas sai em segundos (o índice se "desfaz");
  - com HMAC, sem a chave não há o que calcular.
- **A chave do índice busca, mas não abre nada:** quem a tem sem o cofre só consegue testar valores um a um.
- **Normalização e contexto:**
  - `529.982.247-25` e `52998224725` dão o mesmo índice;
  - o contexto (`"email"`, `"cpf"`) separa os campos: o mesmo valor em dois campos não se cruza;
  - o formato é contrato (mudar invalida os índices gravados), e um teste o segura.
- **Repetido barrado sem saber o valor:** `UNIQUE` no índice.
- **Cada valor cifrado é amarrado à linha e à coluna** (o contexto do cofre). O id é um UUID escolhido antes de gravar,
  porque ele entra no contexto.
- **O hash da senha também vai cifrado:**
  - calcular um scrypt não pede chave;
  - sem cifra, quem escreve no banco grava na linha da vítima o hash de uma senha que ele conhece e entra como ela;
  - cifrado e amarrado, nem o hash que ele calculou nem o de outra linha abrem.
- **Conferência cruzada:** o índice não é cifrado (é ele que se busca). O e-mail aberto é conferido contra o índice da
  própria linha, e isso pega o índice trocado entre dois clientes.
- **Alternativas que ficaram de fora:**
  - *cifra determinística (AES-SIV)* serviria para buscar, mas a mesma chave busca e abre, e ela exige dependência;
  - *o banco inteiro cifrado (SQLCipher, TDE)* protege o arquivo, mas não o dump lógico, nem quem lê pelo SQL, e exige
    um binário. É complementar: cuida do disco, enquanto esta parte cuida do campo.
- **Por que o teste lê o arquivo cru, com controles:**
  - "não achou nada" só vale se a varredura acharia;
  - a primeira versão procurava só texto e não reprovaria um "cofre" que apenas codifica em base64 (o valor guardado é
    base64). A checagem de mutação mostrou isso;
  - hoje ela procura também hex e base64, nos três alinhamentos, e um teste com um cofre falso prova que pega.
- **Limites:**
  - só igualdade;
  - o índice revela valores repetidos;
  - os 2 últimos dígitos do CPF ficam visíveis;
  - o contexto amarra à linha e à coluna, não à versão: quem escreve no banco ainda volta uma linha inteira a um
    backup antigo, ou a apaga.

## QR code: por que não usar uma biblioteca?
- **Em produção, a biblioteca mantida é o padrão,** e o trade-off é assumido.
- **Por que esta existe:**
  - zero dependência na cadeia de suprimentos;
  - risco pequeno: o QR leva o `otpauth://`, que a tela também mostra em texto, então um defeito faz o celular não ler
    e nada vaza.
- **Conferência:** módulo a módulo contra a `segno`, em 560 combinações de versão, nível e máscara.
- **O risco de reinventar apareceu:** o vetor de referência antigo usava uma versão pequena demais para o texto, que era
  cortado em silêncio. A revisão achou; hoje a função recusa, e o vetor foi conferido.
