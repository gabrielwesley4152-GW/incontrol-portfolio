<?php
require_once __DIR__ . '/config.php';

try {
    $pdo = conectarBanco();
} catch (PDOException $e) {
    error_log("Erro MySQL em conexao.php: " . $e->getMessage());
    die("Erro ao conectar ao banco de dados. Tente novamente mais tarde.");
}
