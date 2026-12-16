# kit-seguranca

**Peças de segurança para apps Python que guardam dados pessoais: cofre (DPAPI ou AES-256-GCM), senhas com scrypt,
segundo fator TOTP com códigos de recuperação, limitador de tentativas contra força bruta, auditoria encadeada por HMAC, índice cego para buscar
sem guardar em claro e QR code. Sem dependência obrigatória.**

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
| `cofre` | Cifra segredos com o **DPAPI** (Windows) ou **AES-256-GCM** (Linux/nuvem) | Cada valor diz quem o cifrou: trocar o cofre não impede abrir o antigo. **Contexto por valor** (`clientes/<id>/nome`): copiado para outra linha, não abre. Chave mestra do gerenciador de segredos. Falha fechada: sem cofre, recusa. |
| `senhas` | Hash **scrypt** (parâmetros da OWASP) e política de senha (NIST SP 800-63B) | Parâmetros no próprio hash (endurece depois); `hash_falso` para o login não revelar quem tem conta; recusa as 5000 mais vazadas. |
| `totp` | Segundo fator (RFC 6238), compatível com os aplicativos autenticadores | De **uso único** (o mesmo código não vale duas vezes); só dígitos ASCII; códigos de recuperação de 120 bits guardados como HMAC. |
| `segundo_fator` | O fluxo inteiro do **segundo fator**: cadastro, login com o código ou um **código de recuperação**, troca dos códigos, zerar | Só vale depois de confirmado; uso único sob uma trava (sem corrida); 10 erros seguidos travam o TOTP e só a recuperação entra; semente cifrada e amarrada à conta; no armazém, só HMAC. |
| `limitador` | Limite de tentativas contra **força bruta**, no login e no 2º fator | Conta **antes** de conferir (sem corrida; quem está em espera nem roda o scrypt). Espera que dobra no par conta + endereço: a dona entra de outro lugar. Janelas por conta, endereço e geral. No armazém, só HMAC. |
| `auditoria` | Registro só de acréscimo, **encadeado por HMAC** | **Âncora** fora do banco que pega até o apagamento do fim; numeração dentro da trava (sem corrida); recusa CPF, CNPJ e e-mail no detalhe. |
| `indice` | **Índice cego**: busca por e-mail ou CPF sem o valor em claro no banco | HMAC com chave (o SHA-256 puro de um CPF se desfaz em segundos); normalização (`529.982.247-25` = `52998224725`); um contexto por campo; máscara `•••.•••.•••-25`. |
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

## Como o banco fica protegido
Quem copia o arquivo do banco (ou um backup) não leva nenhum dado pessoal. Cada coluna recebe a proteção que o uso dela
pede:

| No banco | Proteção | Peça |
|---|---|---|
| nome, e-mail, CPF, segredo do 2º fator | cifrados e **amarrados à linha e à coluna** (DPAPI ou AES-256-GCM) | `cofre` |
| e-mail e CPF para **buscar** | índice cego: HMAC com uma chave que fica fora do banco | `indice` |
| senha | hash scrypt (só confere, nunca volta a ser senha), também cifrado e amarrado | `senhas` + `cofre` |
| CPF na listagem | `•••.•••.•••-25` | `indice` |
| quem fez o quê | trilha encadeada, só com ids | `auditoria` |

```python
from kit_seguranca import indice
cpf = indice.IndiceCego(chave_do_indice, "cpf", indice.normalizar_documento)   # chave: 32 bytes, do cofre
cpf.indice("529.982.247-25") == cpf.indice("52998224725")    # True: WHERE cpf_indice = ? acha sem o CPF em claro
```

| Se alguém... | O que acontece |
|---|---|
| copia o banco ou um backup | encontra texto cifrado, hashes e HMACs |
| tenta desfazer o índice testando os ~10^9 CPFs | não consegue: sem a chave do HMAC, não há o que calcular |
| leva também o arquivo de chaves | as chaves estão cifradas pelo cofre (a conta do Windows ou a chave mestra do gerenciador de segredos) |
| altera ou apaga a trilha | `verificar()` aponta onde; a âncora pega até o apagamento do fim |
| pode escrever no banco e copia o nome cifrado de um cliente para outro | não abre: cada valor é cifrado com o contexto `clientes/<id>/<coluna>` |
| grava na linha de outro cliente o hash de uma senha que conhece | não entra: o hash também vai cifrado e amarrado à linha |
| troca o índice de dois clientes | a busca recusa: o e-mail aberto não confere com o índice da linha |

**A prova:** o exemplo [exemplos/banco_protegido.py](exemplos/banco_protegido.py) monta um cadastro em SQLite, e o
teste lê o **arquivo cru** (com o WAL) procurando o nome, o e-mail, o CPF, a senha e o segredo do 2º fator, em texto,
hex e base64. Nada aparece. Dois controles mostram que a varredura acharia: um banco em claro e um "cofre" que só
codifica em base64 reprovam.

**Fora do escopo:**
- cifrar o disco (BitLocker, LUKS) e as permissões do servidor do banco ficam com a infraestrutura;
- contra injeção de SQL, consultas parametrizadas (`?`), como no exemplo;
- quem controla o app em execução abre o cofre, como o próprio app.

**O que o banco ainda revela:**
- que dois registros têm o mesmo e-mail ou CPF (o índice é determinístico: é isso que permite buscar);
- os 2 últimos dígitos do CPF e o tamanho aproximado de cada valor.

**Os limites:**
- a busca é só por igualdade;
- quem pode **escrever** no banco ainda consegue apagar uma linha ou voltá-la inteira a um backup antigo: o contexto
  amarra o valor à linha e à coluna, não à versão.

## Contra força bruta
O `limitador` fica na frente do login. Ele conta a tentativa **antes** de conferir a senha, e quem está em espera nem
chega ao scrypt.

```python
from kit_seguranca import limitador
limite = limitador.Limitador(chave, limitador.ArmazemSqlite("tentativas.db"))   # chave: 32 bytes, do cofre

def entrar(email, senha, endereco):
    try:
        limite.tentativa(conta=email, endereco=endereco)   # ANTES de procurar a conta
    except limitador.MuitasTentativas as e:
        return 429, str(e)                                  # "muitas tentativas; tente de novo em 15 min"
    ...                                                     # confere a senha (hash_falso se a conta não existe)
    limite.acertou(conta=email, endereco=endereco)          # só no login certo
```

| Regra padrão (`PADRAO_LOGIN`) | Contra quem | O efeito |
|---|---|---|
| conta + endereço: 5 falhas seguidas, depois espera de 15 min que dobra até 24 h | um lugar adivinhando a senha de uma conta | 11 senhas no 1º dia, depois 1 por dia |
| conta: 100 por dia (o teto do NIST SP 800-63B) | a mesma conta, de muitos lugares | o ataque distribuído também para |
| endereço: 100 em 10 min | um lugar testando muitas contas | a 101ª espera a mais antiga sair da janela |
| geral: 1000 por minuto | todos juntos | teto contra ataque em massa (ajuste ao tamanho do app) |

- **A dona entra de outro lugar:** a espera é do par conta + endereço. O exemplo simula 30 dias de ataque, e ela entra
  no fim.
- **Não revela quem tem conta:** e-mail sem conta conta igual e recebe a mesma resposta.
- **2º fator:** `PADRAO_SEGUNDO_FATOR` (10 falhas seguidas, depois a mesma espera). Um ano de chutes dá 380 tentativas:
  chance de acertar o código abaixo de 0,12%. Sem limite, o milhão de códigos se esgota.
- **Sem dado pessoal:** e-mail e endereço viram HMAC, e o teste lê o arquivo cru.
- **Recusada não conta:** martelar durante a espera não a estica.

O exemplo completo, que roda: [exemplos/forca_bruta.py](exemplos/forca_bruta.py).

## Segundo fator e códigos de recuperação
O `segundo_fator` junta as peças do `totp` no fluxo inteiro: cadastro, login com o código do aplicativo **ou** um
código de recuperação, troca dos códigos e "perdi o celular". Usa o mesmo armazém do `limitador` (memória ou SQLite) e
o `cofre` para a semente.

```python
from kit_seguranca import cofre, limitador, segundo_fator, totp
fator = segundo_fator.SegundoFator(chave, limitador.ArmazemSqlite("fatores.db", "fatores"), meu_cofre,
                                   totp.Totp("Meu App"))      # meu_cofre: um cofre.Roteador

cadastro = fator.iniciar(conta_id)                  # cadastro.uri vira o QR (qrcode.svg_data_uri)
codigos = fator.confirmar(conta_id, "123456")       # só vale com um código certo; os 10 códigos saem UMA vez
...
fator.conferir(conta_id, codigo)                    # depois da senha: "totp", "recuperacao" ou None
fator.restantes(conta_id)                           # avise quando ficarem poucos
fator.novos_codigos(conta_id)                       # os antigos deixam de valer
fator.zerar(conta_id)                               # perdeu tudo: só depois de conferir a identidade fora do app
```

- **Só vale confirmado:** quem escaneou o QR errado não fica trancado do lado de fora.
- **Uso único, sob uma trava:** o passo do TOTP aceito e o código de recuperação usado ficam gravados. Vinte pedidos ao
  mesmo tempo com o mesmo código: só um passa (o teste confere em memória e no SQLite).
- **Chute aos poucos não funciona:** com 10 erros **seguidos**, o código do aplicativo para de valer e só o de
  recuperação entra. Na frente, o `limitador` com `PADRAO_SEGUNDO_FATOR` faz esperar.
- **Nada em claro no armazém:** a conta vira HMAC, a semente vai cifrada e amarrada à conta (copiada para outra linha,
  não abre), e os códigos de recuperação são HMAC com chave. O teste lê o arquivo cru.

## Decisões
O porquê de cada escolha, a alternativa que ficou de fora e o limite honesto estão em
[docs/decisoes.md](docs/decisoes.md). Entre elas: por que scrypt e não SHA-256; por que HMAC encadeado e não um log
comum; o que a âncora resolve; por que índice cego e não SHA-256 ou o banco inteiro cifrado; por que contar a
tentativa antes de conferir a senha, e por que a regra por conta é janela e não espera que dobra; por que um QR próprio,
com o trade-off reconhecido.

## Testes
```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```
- **TOTP:** os vetores oficiais da RFC 6238 (SHA-1, SHA-256, SHA-512).
- **Auditoria:** cada tipo de adulteração (alterar, apagar no meio, apagar o fim, apagar tudo, chave errada, âncora
  mexida) e seis escritas ao mesmo tempo.
- **QR:** um vetor conferido com a `segno`.
- **Banco:** o arquivo cru não tem nenhum dado pessoal; os controles provam que a varredura acharia.
- **Limitador:**
  - um ano de ataque num relógio simulado, contra o login e contra o 2º fator;
  - 20 tentativas ao mesmo tempo, de dois "processos" no mesmo arquivo: passam exatamente 5;
  - o arquivo cru sem e-mail nem endereço;
  - um armazém de terceiros que nunca apaga nada, para provar que a lógica não depende da faxina.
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
- **Limitador:**
  - quem tem MUITOS endereços consegue pôr uma conta em espera (100 por dia). É o preço de qualquer limite por conta;
    um atacante com um endereço só não consegue;
  - atrás de um proxy, o app precisa passar o endereço real do cliente (o `X-Forwarded-For` só do proxy em que confia).
    Senão, todos parecem o mesmo endereço;
  - o armazém em memória é de um processo só; com vários processos ou servidores, o SQLite ou um armazém próprio.
- Versão 0.5.0, fora do PyPI: a API ainda pode mudar.

## Licença
[MIT](LICENSE). A lista das senhas mais vazadas (`dados/senhas_comuns.txt`) vem do SecLists, também MIT (o aviso está no
próprio arquivo).

## Sobre
Projeto pessoal, extraído e generalizado com apoio de IA (Claude Code) como par de programação. As decisões e os
testes estão documentados.
