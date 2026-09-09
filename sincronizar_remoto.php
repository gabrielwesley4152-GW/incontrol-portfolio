<?php
/**
 * SINCRONIZADOR REMOTO MULTI-UNIDADE (Unidade 1 e Unidade 2)
 *
 * Script de uso interno (CLI/agendador) — não é pensado para ser acessado
 * via navegador (ver bloqueio correspondente no .htaccess).
 */

require_once __DIR__ . '/config.php';

$ip_servidor_remoto = IP_SERVIDOR_REMOTO_U2; // IP da área de trabalho remota (Ethernet0) onde roda o server.py
$token_secreto = TOKEN_SECRETO_REMOTO_U2;
$unidades = ['U1', 'U2'];

$pasta_base_xampp = __DIR__ . DIRECTORY_SEPARATOR . 'CSV_Incontrol';

foreach ($unidades as $unidade) {
    echo "==================================================\n";
    echo " Sincronizando Unidade: $unidade\n";
    echo "==================================================\n";

    $url = "http://{$ip_servidor_remoto}:5000/run-sync";
    $payload = json_encode(['unidade' => $unidade]);

    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_POST, true);
    curl_setopt($ch, CURLOPT_POSTFIELDS, $payload);
    curl_setopt($ch, CURLOPT_HTTPHEADER, [
        'Content-Type: application/json',
        "X-Sync-Token: $token_secreto"
    ]);
    curl_setopt($ch, CURLOPT_TIMEOUT, 600);

    $resposta = curl_exec($ch);
    $http_code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($http_code !== 200 || !$resposta) {
        echo "[ERRO $unidade] Falha na comunicação com o servidor. HTTP: $http_code\n";
        continue;
    }

    $json = json_decode($resposta, true);
    if (!$json || empty($json['sucesso'])) {
        echo "[ERRO $unidade] " . ($json['erro'] ?? 'Erro desconhecido') . "\n";
        continue;
    }

    $pasta_destino = $pasta_base_xampp . DIRECTORY_SEPARATOR . $unidade;
    if (!is_dir($pasta_destino)) {
        mkdir($pasta_destino, 0777, true);
    }

    // basename() é essencial aqui: o nome do arquivo vem de uma resposta de
    // rede (servidor remoto). Sem isso, um "nome_arquivo" malicioso como
    // "..\..\..\alvo.php" (ou um caminho absoluto) faria o file_put_contents
    // abaixo escrever fora da pasta CSV_Incontrol — já aconteceu de um valor
    // inesperado criar uma pasta inteira com o caminho literal (ver histórico).
    $nome_arquivo = basename((string)($json['nome_arquivo'] ?? ''));
    if ($nome_arquivo === '' || $nome_arquivo === '.' || $nome_arquivo === '..') {
        echo "[ERRO $unidade] Nome de arquivo inválido recebido do servidor remoto.\n";
        continue;
    }
    $conteudo_csv = base64_decode((string)($json['csv_base64'] ?? ''), true);
    if ($conteudo_csv === false) {
        echo "[ERRO $unidade] Conteúdo CSV inválido (base64 corrompido).\n";
        continue;
    }
    $caminho_final = $pasta_destino . DIRECTORY_SEPARATOR . $nome_arquivo;

    file_put_contents($caminho_final, $conteudo_csv);
    echo "[SUCESSO $unidade] CSV gravado em: $caminho_final\n\n";
}

// Chama a importação automática local no banco MySQL
require_once __DIR__ . '/auto_import.php';