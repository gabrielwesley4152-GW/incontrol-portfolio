<?php
/**
 * CONFIGURAÇÃO CENTRAL — credenciais e parâmetros usados por vários arquivos
 * (index.php, ajax_sincronizar.php, receber_evento_facial.php, conexao.php).
 *
 * Antes, cada arquivo tinha sua própria cópia dessas credenciais — o que já
 * causou divergência (ex.: a correção de fuso horário só entrava em alguns
 * lugares porque a lógica estava duplicada). Agora é um só lugar.
 */

declare(strict_types=1);

// -----------------------------------------------------------------------------
// CARREGAMENTO DE VARIÁVEIS DE AMBIENTE (.env)
// Credenciais nunca devem ficar em texto puro no código-fonte.
// -----------------------------------------------------------------------------
if (!function_exists('carregarEnv')) {
    function carregarEnv(string $caminho): void {
        if (!is_file($caminho)) {
            return;
        }
        foreach (file($caminho, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $linha) {
            $linha = trim($linha);
            if ($linha === '' || str_starts_with($linha, '#') || !str_contains($linha, '=')) {
                continue;
            }
            [$chave, $valor] = explode('=', $linha, 2);
            $chave = trim($chave);
            $valor = trim($valor);
            if ($chave !== '' && getenv($chave) === false) {
                putenv("$chave=$valor");
            }
        }
    }
}
carregarEnv(__DIR__ . '/.env');

// -----------------------------------------------------------------------------
// BANCO DE DADOS
// -----------------------------------------------------------------------------
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'Dashboard_Incontrol');
define('DB_USER', getenv('DB_USER') ?: '');
define('DB_PASS', getenv('DB_PASS') ?: '');

/**
 * Abre uma conexão PDO padrão com o banco (mesmas opções em todo o sistema).
 */
function conectarBanco(): PDO {
    return new PDO(
        "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=utf8mb4",
        DB_USER,
        DB_PASS,
        [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci",
        ]
    );
}

// -----------------------------------------------------------------------------
// DISPOSITIVOS FACIAIS (SS 3532 MF / MF W) — Unidade 1 e Unidade 2
// Login/senha dos dispositivos vêm do .env (mesma credencial nos 4 aparelhos).
// -----------------------------------------------------------------------------
define('FACIAL_DEVICE_LOGIN', getenv('FACIAL_DEVICE_LOGIN') ?: '');
define('FACIAL_DEVICE_PASSWORD', getenv('FACIAL_DEVICE_PASSWORD') ?: '');

define('DISPOSITIVOS_FACIAIS', [
    '192.0.2.10'  => ['direcao' => 'Entrada', 'dispositivo' => 'SS 3532 MF - Entrada',   'unidade' => 'U1', 'login' => FACIAL_DEVICE_LOGIN, 'senha' => FACIAL_DEVICE_PASSWORD],
    '192.0.2.11' => ['direcao' => 'Saída',   'dispositivo' => 'SS 3532 MF - Saída',     'unidade' => 'U1', 'login' => FACIAL_DEVICE_LOGIN, 'senha' => FACIAL_DEVICE_PASSWORD],
    '192.0.2.20' => ['direcao' => 'Entrada', 'dispositivo' => 'SS 3532 MF W - Entrada', 'unidade' => 'U2', 'login' => FACIAL_DEVICE_LOGIN, 'senha' => FACIAL_DEVICE_PASSWORD],
    '192.0.2.21' => ['direcao' => 'Saída',   'dispositivo' => 'SS 3532 MF W - Saída',   'unidade' => 'U2', 'login' => FACIAL_DEVICE_LOGIN, 'senha' => FACIAL_DEVICE_PASSWORD],
]);

// -----------------------------------------------------------------------------
// SINCRONIZAÇÃO REMOTA — unidade U2 (fluxo antigo via CSV/server.py)
// -----------------------------------------------------------------------------
define('IP_SERVIDOR_REMOTO_U2', getenv('REMOTE_U2_IP') ?: '');
define('TOKEN_SECRETO_REMOTO_U2', getenv('REMOTE_U2_TOKEN') ?: '');
