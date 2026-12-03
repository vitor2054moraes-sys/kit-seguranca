"""scrypt e a política de senha. Os testes usam N baixo (rápido); o padrão é o da OWASP (2^17)."""
from kit_seguranca import senhas

LEVE = senhas.Parametros(n=2 ** 10)


def test_hash_confere_e_carrega_os_parametros():
    s = senhas.Senhas(LEVE)
    h = s.gerar_hash("girassol azul no telhado")
    assert h.startswith("scrypt$1024$8$1$") and "girassol" not in h
    assert s.verificar("girassol azul no telhado", h) and not s.verificar("girassol azul no telhadO", h)
    assert h != s.gerar_hash("girassol azul no telhado")                       # sal aleatório
    assert not s.verificar("x", "md5$abc") and not s.verificar("x", "lixo")


def test_endurecer_depois_pede_rehash():
    h = senhas.Senhas(LEVE).gerar_hash("frase comprida de teste")
    forte = senhas.Senhas(senhas.Parametros(n=2 ** 11))
    assert forte.precisa_rehash(h) and forte.verificar("frase comprida de teste", h)   # o antigo continua valendo
    assert not senhas.Senhas(LEVE).precisa_rehash(h)
    assert senhas.Parametros().n == 2 ** 17                                    # o padrão é o da OWASP


def test_hash_falso_para_conta_inexistente():
    s = senhas.Senhas(LEVE)
    assert s.hash_falso() == s.hash_falso() and not s.verificar("qualquer coisa", s.hash_falso())


def test_politica():
    assert senhas.problemas("girassol azul no telhado") == []
    assert "pelo menos 12" in senhas.problemas("curta")[0]
    assert senhas.problemas("q1w2e3r4t5y6") == ["essa senha é comum ou repetitiva demais"]    # das mais vazadas
    assert senhas.problemas("aaaaaaaaaaaaaaa") == ["essa senha é comum ou repetitiva demais"]
    assert senhas.problemas("mariana2026segura", email="mariana@example.com") == ["não use o seu nome ou e-mail na senha"]
    assert senhas.problemas("x" * 129)[0].startswith("use no máximo")
    assert len(senhas.vazadas()) == 5000


def test_senha_provisoria():
    p = senhas.senha_provisoria()
    assert len(p) == 19 and not set(p) & set("0O1lI") and senhas.problemas(p) == []
