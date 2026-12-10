<?php
// scan_security.php - Vulnerabilidades em PHP
// Varredura de segurança em projetos PHP, pela linha de comando:
//   php scan_security.php /caminho/do/projeto
//
// Código de saída: 0 = nenhum problema, 1 = problemas encontrados,
// 2 = erro de uso (diretório inválido etc.) — dá pra usar em automação.

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "Este programa deve ser executado na linha de comando.\n");
    exit(2);
}

$targetDir = $argv[1] ?? __DIR__;

if (!is_dir($targetDir)) {
    fwrite(STDERR, "Erro: diretório não encontrado: {$targetDir}\n");
    fwrite(STDERR, "Uso: php scan_security.php /caminho/do/projeto\n");
    exit(2);
}

// Pastas que não são código do projeto (dependências e controle de versão)
$pastasIgnoradas = ['vendor', 'node_modules', '.git'];

// Regras de detecção: [rótulo, expressão regular]
$regras = [
    // SQL montado com entrada do usuário direto na consulta
    ['Risco de injeção SQL',
        '/(\$_(GET|POST|REQUEST|COOKIE)\s*\[.*?\].*(?:query|exec|prepare)\s*\(\s*["\'].*?\$)/i'],
    ['Risco de injeção SQL (concatenação na consulta)',
        '/(?:query|exec|prepare)\s*\(\s*(["\'])(?:(?!\1).)*\1\s*\.\s*\$/i'],
    // Senha comparada em texto simples (== ou ===, nos dois sentidos)
    ['Possível senha em texto simples',
        '/(\$_(POST|GET|REQUEST)\s*\[\s*[\'"]password[\'"]\s*\]\s*===?\s*[\'"]|[\'"][^\'"]*[\'"]\s*===?\s*\$_(POST|GET|REQUEST)\s*\[\s*[\'"]password[\'"]\s*\])/i'],
    // Hash fraco para senha
    ['Hash fraco (md5/sha1) — não use para senha',
        '/\b(md5|sha1)\s*\(\s*\$_(POST|GET|REQUEST)/i'],
    // Funções de execução de alto risco (não casa método ->exec() nem definição)
    ['Função de execução de alto risco',
        '/(?<!->)(?<!::)(?<!function\s)\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open)\s*\(/i'],
    // Desserialização de entrada do usuário
    ['unserialize() com entrada do usuário',
        '/\bunserialize\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/i'],
    // Inclusão de arquivo controlado pelo usuário
    ['Inclusão de arquivo com entrada do usuário (LFI/RFI)',
        '/\b(include|include_once|require|require_once)\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)/i'],
    // Saída sem escape de entrada do usuário (XSS)
    ['Possível XSS (echo de entrada sem escape)',
        '/\b(echo|print)\s+\$_(GET|POST|REQUEST|COOKIE)\s*\[/i'],
];

echo "Iniciando varredura de segurança em: {$targetDir}\n";
$issues = [];
$arquivosVarridos = 0;

$iterator = new RecursiveIteratorIterator(
    new RecursiveCallbackFilterIterator(
        new RecursiveDirectoryIterator($targetDir, FilesystemIterator::SKIP_DOTS),
        function (SplFileInfo $atual) use ($pastasIgnoradas): bool {
            if ($atual->isDir()) {
                return !in_array($atual->getFilename(), $pastasIgnoradas, true);
            }
            return true;
        }
    )
);

foreach ($iterator as $file) {
    // extensão sem diferenciar maiúsculas (.php, .PHP, .Php...)
    if (strtolower($file->getExtension()) !== 'php') {
        continue;
    }
    if (!$file->isReadable()) {
        continue;
    }

    $content = file_get_contents($file->getPathname());
    if ($content === false) {
        continue;
    }
    $arquivosVarridos++;
    $lines = explode("\n", $content);

    foreach ($lines as $lineNum => $line) {
        foreach ($regras as [$rotulo, $padrao]) {
            if (preg_match($padrao, $line)) {
                $issues[] = "{$rotulo}: {$file->getPathname()}:"
                    . ($lineNum + 1) . ' -> ' . trim($line);
            }
        }
    }
}

echo "Arquivos PHP varridos: {$arquivosVarridos}\n";

if (empty($issues)) {
    echo "Nenhum padrão de alto risco óbvio encontrado.\n";
    exit(0);
}

echo 'Encontrados ' . count($issues) . " possíveis problemas:\n";
foreach ($issues as $issue) {
    echo "[!] {$issue}\n";
}
exit(1);
