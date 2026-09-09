<?php
/**
 * Script de uso interno (CLI/agendador) — não é pensado para ser acessado
 * via navegador (ver bloqueio correspondente no .htaccess).
 */
require_once __DIR__ . '/config.php';

// 1. Conexões com os Bancos de Dados
try {
    // Banco do InControl (PostgreSQL)
    $pg = new PDO(
        "pgsql:host=" . (getenv('INCONTROL_PG_HOST') ?: '') . ";port=5432;dbname=incontrol",
        getenv('INCONTROL_PG_USER') ?: '',
        getenv('INCONTROL_PG_PASS') ?: ''
    );
    $pg->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

    // Banco de Dashboard (usa as mesmas credenciais centralizadas em config.php)
    $my = conectarBanco();
} catch (PDOException $e) {
    error_log("Erro de conexão em sync.php: " . $e->getMessage());
    header("Location: index.php?erro=" . urlencode("Erro ao conectar aos bancos de dados. Tente novamente mais tarde."));
    exit;
}

// 2. Buscar eventos brutos do InControl
// NOTA: Assim que você rodar o mapear.php, ajuste os nomes dos campos abaixo se necessário
try {
    $sql_pg = "SELECT e.id, u.nome as usuario, d.nome as dispositivo, e.data_hora 
               FROM tb_evento e
               JOIN tb_usuario u ON e.usuario_id = u.id
               JOIN tb_dispositivo d ON e.dispositivo_id = d.id
               ORDER BY u.nome, d.nome, e.data_hora ASC";

    $stmt = $pg->query($sql_pg);
    $eventos_brutos = $stmt->fetchAll(PDO::FETCH_ASSOC);
} catch (Exception $e) {
    header("Location: index.php?erro=" . urlencode("Erro ao ler dados do InControl. Verifique as tabelas."));
    exit;
}

// 3. Aplicar a Regra de Negócio (Filtro de Debounce de 5 minutos)
$eventos_filtrados = [];
$ultimo_acesso = []; 

foreach ($eventos_brutos as $evento) {
    $chave_unica = $evento['usuario'] . '_' . $evento['dispositivo'];
    $timestamp_atual = strtotime($evento['data_hora']);

    if (isset($ultimo_acesso[$chave_unica])) {
        $diferenca_segundos = $timestamp_atual - $ultimo_acesso[$chave_unica];
        
        // Ignora leituras duplicadas feitas em menos de 5 minutos (300 segundos)
        if ($diferenca_segundos < 300) {
            continue; 
        }
    }

    $ultimo_acesso[$chave_unica] = $timestamp_atual;
    $eventos_filtrados[] = $evento;
}

// 4. Salvar os dados limpos no MySQL do XAMPP
$sql_insert = "INSERT IGNORE INTO acessos_filtrados (id_evento_original, usuario_nome, dispositivo_nome, data_hora) 
               VALUES (:id, :usuario, :dispositivo, :data_hora)";
$stmt_insert = $my->prepare($sql_insert);

$salvos = 0;
foreach ($eventos_filtrados as $ev) {
    $stmt_insert->execute([
        ':id' => $ev['id'],
        ':usuario' => $ev['usuario'],
        ':dispositivo' => $ev['dispositivo'],
        ':data_hora' => $ev['data_hora']
    ]);
    if ($stmt_insert->rowCount() > 0) {
        $salvos++;
    }
}

// O PULO DO GATO: Em vez de dar um echo em uma tela branca, 
// redirecionamos de volta para o dashboard enviando a quantidade de novos registros!
header("Location: index.php?sucesso=true&qtd=" . $salvos);
exit;