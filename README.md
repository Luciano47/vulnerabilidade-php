# Vulnerabilidades em PHP

Varredura de segurança em projetos PHP pela linha de comando:
aponta arquivo e linha de cada padrão de alto risco encontrado.

## Como usar

```bash
php scan_security.php /caminho/do/projeto
```

Sem argumento, varre a pasta atual. Ignora `vendor/`, `node_modules/`
e `.git/` (não é código do projeto).

Código de saída: `0` = nenhum problema, `1` = problemas encontrados,
`2` = erro de uso — dá pra usar em automação e alertas.

## O que detecta

- **Injeção SQL** — entrada do usuário (`$_GET`, `$_POST`…) montada
  direto na consulta, inclusive por concatenação
- **Senha em texto simples** — comparação direta com string (`==`/`===`)
- **Hash fraco** — `md5()`/`sha1()` em senha
- **Execução de código/comando** — `eval`, `system`, `shell_exec`…
- **unserialize()** com entrada do usuário
- **Inclusão de arquivo** controlada pelo usuário (LFI/RFI)
- **XSS** — `echo` de entrada sem escape

## Exemplos

```bash
php scan_security.php exemplo-vulneravel   # 7 problemas, saída 1
php scan_security.php exemplo-seguro       # nenhum problema, saída 0
```

É uma varredura por padrões (linha a linha): rápida e boa para uma
primeira passada, mas não substitui revisão de código nem análise
de fluxo de dados.
