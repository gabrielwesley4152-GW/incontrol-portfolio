<?php
/**
 * IMPORTADOR AUTOMÁTICO DE CSV - UNIDADES U1 E U2
 */

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/helpers.php';

$pasta_base_csv = __DIR__ . DIRECTORY_SEPARATOR . 'CSV_Incontrol';
$unidades = ['U1', 'U2'];

try {
    $pdo = conectarBanco();

    // Alguém pode já ter mesclado nomes duplicados manualmente na tela
    // "Duplicados" — sem isso, toda vez que esse importador rodar de novo
    // ele recria o nome antigo a partir do CSV, desfazendo a mesclagem.
    $aliasMesclagem = resolverAliasMesclagem($pdo);

    foreach ($unidades as $unidade) {
        $pasta_unidade = $pasta_base_csv . DIRECTORY_SEPARATOR . $unidade;
        echo "\n[INFO] Procurando arquivos CSV em: $pasta_unidade\n";

        if (!is_dir($pasta_unidade)) {
            echo "[AVISO] Pasta não encontrada para $unidade.\n";
            continue;
        }

        $arquivos = glob($pasta_unidade . DIRECTORY_SEPARATOR . '*.csv');
        if (empty($arquivos)) {
            echo "[ATENÇÃO] Nenhum arquivo CSV encontrado para a unidade $unidade.\n";
            continue;
        }

        usort($arquivos, fn($a, $b) => filemtime($b) - filemtime($a));
        $ultimo_csv = $arquivos[0];
        echo "[SUCESSO] [$unidade] Arquivo localizado: " . basename($ultimo_csv) . "\n";

        $handle = fopen($ultimo_csv, "r");
        if ($handle === FALSE) continue;

        fgetcsv($handle, 2000, ";"); // Pula cabeçalho
        $eventos_brutos = [];

        while (($row = fgetcsv($handle, 2000, ";")) !== FALSE) {
            if (count($row) < 12) continue;
            $nome = trim($row[0]);
            $dh = trim($row[11]);
            $disp = trim($row[9]);
            $ponto = trim($row[10]);

            if (empty($nome) || empty($dh)) continue;
            if (isRegistroSaida($ponto, $disp)) continue;

            $ts = strtotime($dh);
            if (!$ts) continue;

            $eventos_brutos[] = [
                'nome' => $nome, 
                'matricula' => trim($row[3]),
                'departamento' => empty(trim($row[4])) ? 'Outros / Terceiros' : trim($row[4]),
                'tipo' => empty(trim($row[5])) ? 'Facial' : trim($row[5]),
                'dispositivo' => $disp, 
                'ponto_acesso' => $ponto,
                'timestamp' => $ts, 
                'data_hora' => date('Y-m-d H:i:s', $ts),
                'status' => trim($row[12])
            ];
        }
        fclose($handle);

        usort($eventos_brutos, fn($a, $b) => $a['timestamp'] <=> $b['timestamp']);

        $stmt_check = $pdo->prepare("
            SELECT id FROM acessos_refeitorio 
            WHERE usuario_nome = :nome 
              AND unidade = :unid
              AND TIMESTAMPDIFF(SECOND, data_hora, :dh) >= 0 
              AND TIMESTAMPDIFF(SECOND, data_hora, :dh) < 1800 
            LIMIT 1
        ");

        $stmt_insert = $pdo->prepare("
            INSERT INTO acessos_refeitorio 
            (usuario_nome, matricula, departamento, credencial_tipo, dispositivo, ponto_acesso, data_hora, status_evento, unidade) 
            VALUES (:nome, :mat, :dep, :tipo, :disp, :pa, :dh, :st, :unid)
        ");

        $inseridos = 0;
        $ultimos_ts = [];

        foreach ($eventos_brutos as $ev) {
            if (strcasecmp($ev['status'], 'Acesso Liberado') !== 0) continue;

            $u_nome = garantirUtf8($ev['nome']);
            $matricula = garantirUtf8($ev['matricula']);
            $departamento = garantirUtf8($ev['departamento']);
            $curr_ts = $ev['timestamp'];

            // Se essa pessoa já foi mesclada manualmente antes, usa o nome/
            // matrícula/departamento definitivos escolhidos ali, em vez do
            // que veio no CSV agora — senão toda reimportação desfaz a
            // mesclagem sozinha.
            $chaveAlias = normalizarNomeComparacao($u_nome);
            if (isset($aliasMesclagem[$chaveAlias])) {
                $alvo = $aliasMesclagem[$chaveAlias];
                $u_nome = $alvo['nome'];
                if (!empty($alvo['matricula'])) $matricula = $alvo['matricula'];
                if (!empty($alvo['departamento'])) $departamento = $alvo['departamento'];
            }

            if (isset($ultimos_ts[$u_nome]) && ($curr_ts - $ultimos_ts[$u_nome]) < 1800) {
                continue;
            }

            $stmt_check->execute([':nome' => $u_nome, ':dh' => $ev['data_hora'], ':unid' => $unidade]);
            if ($stmt_check->fetch()) continue;

            $stmt_insert->execute([
                ':nome' => $u_nome,
                ':mat' => $matricula,
                ':dep' => $departamento,
                ':tipo' => $ev['tipo'],
                ':disp' => $ev['dispositivo'],
                ':pa' => $ev['ponto_acesso'],
                ':dh' => $ev['data_hora'],
                ':st' => $ev['status'],
                ':unid' => $unidade
            ]);

            $ultimos_ts[$u_nome] = $curr_ts;
            $inseridos++;
        }

        echo "[SUCESSO $unidade] Importação concluída! $inseridos novos acessos inseridos.\n";
    }

} catch (Exception $e) {
    error_log("Erro em auto_import.php: " . $e->getMessage());
    echo "[ERRO] Falha na importação automática. Veja o log do servidor para detalhes.\n";
    // Quando este arquivo é chamado via require() pelo ajax_sincronizar.php,
    // NÃO podemos usar exit() aqui — isso mataria a resposta JSON no meio do
    // caminho. exit() só acontece quando o script roda sozinho (bat/CLI).
    if (!defined('INCONTROL_SYNC_VIA_AJAX')) {
        exit(1);
    }
}