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

## Segundo fator: por que um fluxo pronto, e por que travar o TOTP?
- **Por que o fluxo:** as peças do `totp` sozinhas deixam para cada app as partes onde se erra: ativar sem confirmar
  (quem escaneou errado fica trancado), conferir e gravar o uso em dois passos (dois pedidos com o mesmo código
  passam), esquecer de marcar o código de recuperação como usado. O `segundo_fator` faz tudo sob a trava do armazém.
- **Por que travar o TOTP com 10 erros seguidos, e não a conta:** o `limitador` já faz esperar; isto é a segunda linha.
  Quem chuta aos poucos, respeitando a espera, para no 10º erro, e a dona ainda entra com um código de recuperação.
  Trancar a conta inteira daria ao atacante o poder de tirar a dona do app.
- **Por que HMAC na conta e na recuperação:** 120 bits de entropia dispensam o scrypt; a chave impede conferir um
  código pelo banco roubado. A conta como HMAC segue o `limitador` (LGPD: o armazém não diz de quem é a linha).
- **Por que a semente vai cifrada com contexto:** quem escreve no banco não consegue copiar a semente de uma conta
  para outra (o cofre confere o contexto, como em `cofre`).
- **Limite honesto:** zerar o fator é o caminho de quem perdeu o celular e os códigos; a biblioteca não confere
  identidade (isso é do app, de preferência fora dele, como o ASVS 6.4.4 pede).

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

## Limitador: por que contar antes de conferir, e por que duas formas de contar?
- **Contar ANTES de conferir:** a tentativa é gravada, e só depois a senha é conferida. A contagem e a gravação ficam na
  mesma trava (no SQLite, `BEGIN IMMEDIATE`). Contando depois, 20 pedidos ao mesmo tempo passariam todos antes do
  primeiro erro ser gravado. E quem está em espera nem roda o scrypt: o limite protege também a CPU.
- **Recusada não conta:** se contasse, martelar durante a espera a esticaria sem fim, inclusive a de quem só errou.
- **Espera que dobra no par conta + endereço:** 5 falhas seguidas, depois 15 min, dobrando até 24 h; o acerto zera. Um
  endereço consegue 11 senhas no 1º dia e 1 por dia depois disso. O endereço entra na chave para a dona da conta
  entrar de outro lugar.
- **Janela na conta (100 por dia), e não espera que dobra:**
  - ela pega o ataque distribuído, de muitos endereços;
  - na primeira versão era espera que dobra a partir de 20 falhas seguidas. O exemplo de 30 dias mostrou o defeito:
    um atacante sozinho, já preso na regra de cima, chegava às 20 falhas em duas semanas e trancava a dona;
  - com 100 por dia, um endereço sozinho nunca chega lá. 100 é o teto de falhas seguidas do NIST SP 800-63B.
- **Endereço e geral:** janelas simples. O acerto não as zera: acertar a PRÓPRIA conta não pode limpar o placar de
  quem ataca.
- **HMAC nas chaves:**
  - sem ele, o banco de tentativas guardaria e-mails e endereços (dado pessoal, LGPD);
  - SHA-256 puro não serve: os ~4 bilhões de endereços IPv4 se testam em minutos.
- **`esquece`:** a espera que dobra esquece as falhas depois de 2 dias sem tentativa. Precisa ser maior que o teto (24
  h): senão quem espera o teto ganharia a contagem zerada.
- **A lógica não depende da faxina:** a linha vencida pode continuar no armazém, porque a lógica confere o tempo
  sozinha. Um teste usa um armazém que nunca apaga nada.
- **Falha fechada:** valor faltando ou nome desconhecido (`ip=` no lugar de `endereco=`) é `ValueError`, não uma regra
  desligada em silêncio.
- **Conferido com defeitos plantados:** sem trava, recusada contando, acerto zerando o endereço, sem normalizar
  maiúsculas, sem HMAC, espera que não dobra, escopo fora da chave… cada um reprova algum teste. Na primeira rodada,
  quatro passaram:
  - um era equivalente: sem o `BEGIN IMMEDIATE`, o `DELETE` logo em seguida já trava o banco;
  - um estava mal montado;
  - dois mostraram testes fracos: a corrida só contava quem passou (agora confere que as outras 15 foram barradas, e
    não que quebraram), e o `esquece` só era testado com armazéns que já apagam a linha vencida.
  Os testes foram reforçados, e as quatro hoje reprovam.
- **Alternativas que ficaram de fora:**
  - *bloquear a conta até o administrador soltar:* um atacante trancaria qualquer pessoa;
  - *CAPTCHA:* depende de tela e de serviço de terceiros; fica a cargo do app;
  - *balde de fichas (token bucket):* equivale à janela neste uso, mas "100 em 10 min" é mais fácil de explicar e de
    testar.
- **Limites:**
  - quem tem MUITOS endereços põe uma conta em espera (100 por dia); a saída é a redefinição de senha por e-mail, que
    chama `acertou()`;
  - atrás de um proxy, passar o endereço real é responsabilidade do app;
  - o armazém em memória é de um processo só.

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
