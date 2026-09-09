<?php
/**
 * SCRIPT DE EXPORTAÇÃO AUTOMÁTICA EM CSV - INCONTROL
 * Sempre sobrescreve o arquivo 'relatorio_atual.csv'
 *
 * Script de uso interno (CLI/agendador) — não é pensado para ser acessado
 * via navegador (ver bloqueio correspondente no .htaccess).
 */

require_once __DIR__ . '/config.php';

// -----------------------------------------------------------------------------
// 1. CONEXÃO COM O BANCO DE DADOS (credenciais centralizadas em config.php)
// -----------------------------------------------------------------------------
$conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
if ($conn->connect_error) {
    error_log("Erro de conexão em gerar_relatorio_rede.php: " . $conn->connect_error);
    die("Erro ao conectar ao banco de dados. Tente novamente mais tarde.");
}
$conn->set_charset("utf8mb4");

// -----------------------------------------------------------------------------
// 2. DEFINE O DESTINO E O NOME FIXO DO ARQUIVO
// -----------------------------------------------------------------------------
// Pasta onde o arquivo CSV será salvo
$pasta_destino = "C:\\Relatorios_Incontrol\\";

if (!is_dir($pasta_destino)) {
    mkdir($pasta_destino, 0777, true);
}

// Nome fixo para sempre sobrescrever
$nome_arquivo = $pasta_destino . "relatorio_atual.csv";
$file = fopen($nome_arquivo, 'w');

if (!$file) {
    error_log("Erro ao criar/sobrescrever arquivo de relatório: " . $nome_arquivo);
    die("Erro ao gerar o arquivo de relatório. Verifique as permissões da pasta de destino.");
}

// -----------------------------------------------------------------------------
// 3. GRAVAÇÃO DOS DADOS EM CSV
// -----------------------------------------------------------------------------
// BOM do UTF-8 para acentuação no Excel
fprintf($file, chr(0xEF).chr(0xBB).chr(0xBF));

// Cabeçalhos das Colunas
fputcsv($file, [
    'ID', 
    'Usuário', 
    'Matrícula', 
    'Departamento', 
    'Credencial', 
    'Dispositivo', 
    'Data e Hora', 
    'Status'
], ';');

// Consulta na tabela correta: acessos_refeitorio
$sql = "SELECT id, usuario_nome, matricula, departamento, credencial_tipo, dispositivo, data_hora, status_evento 
        FROM acessos_refeitorio 
        ORDER BY data_hora DESC";

$result = $conn->query($sql);

if ($result && $result->num_rows > 0) {
    while ($row = $result->fetch_assoc()) {
        fputcsv($file, [
            $row['id'],
            $row['usuario_nome'],
            $row['matricula'],
            $row['departamento'],
            $row['credencial_tipo'],
            $row['dispositivo'],
            $row['data_hora'],
            $row['status_evento']
        ], ';');
    }
}

fclose($file);
$conn->close();

echo "Sucesso: O arquivo '" . $nome_arquivo . "' foi gerado e atualizado!\n";
?>