<?php
/**
 * ENDPOINT AJAX - Sincronização
 * Chamado pelo botão "Sincronizar InControl" no index.php.
 *
 *  - Unidade U1: sincroniza DIRETO com os dois dispositivos faciais Intelbras
 *    SS 3532 MF (entrada/saída), via API REST nativa do próprio equipamento
 *    (login.fcgi + load_objects.fcgi), sem passar mais pelo InControl.
 *  - Unidade U2: continua no fluxo antigo (busca CSV no servidor remoto por
 *    unidade + importa no MySQL via auto_import.php).
 *
 * Devolve JSON em vez de só imprimir texto, e respeita a sessão/permissão de
 * quem está logado.
 */

declare(strict_types=1);
error_reporting(E_ALL);
ini_set('display_errors', '0'); // nunca deixar warning/notice quebrar o JSON

// Se o navegador cancelar a requisição (botão "Parar"), o PHP deve perceber
// e interromper o processamento assim que possível, em vez de continuar
// rodando a sincronização em segundo plano até o fim.
ignore_user_abort(false);

// Sincronizar U1 + U2 em sequência pode passar de 1 minuto facilmente, então
// damos folga aqui (o padrão do PHP/Apache no XAMPP é 30s).
set_time_limit(1300);
ini_set('max_execution_time', '1300');

session_start();
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

function respond(array $payload, int $httpCode = 200): void {
    http_response_code($httpCode);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE);
    exit;
}

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/helpers.php';

// -----------------------------------------------------------------------------
// CONFIGURAÇÃO — sincronização remota InControl (usada só pela unidade U2)
// -----------------------------------------------------------------------------
$pasta_base_xampp = __DIR__ . DIRECTORY_SEPARATOR . 'CSV_Incontrol';

// -----------------------------------------------------------------------------
// Duração da captura ao vivo pelo botão "Sincronizar" (em segundos). Esse
// equipamento NÃO tem endpoint oficial de busca por intervalo de datas — a
// API real (cgi-bin/eventManager.cgi, documentada pela Intelbras) só permite
// abrir uma conexão e "escutar" os acessos enquanto eles acontecem. Por isso
// o botão vira uma captura ao vivo de alguns segundos, não uma busca
// histórica. A cobertura completa (24h) fica por conta do recebimento
// automático em receber_evento_facial.php (modo "Servidor de Envio de
// Eventos" configurado no próprio equipamento).
const DURACAO_CAPTURA_AO_VIVO_SEGUNDOS = 12;

// Dispositivos faciais da unidade U1 (a única com captura ao vivo pelo botão
// hoje — a U2 continua no fluxo de CSV remoto abaixo).
$dispositivos_faciais_al = array_values(array_filter(
    array_map(
        fn($ip, $d) => $d['unidade'] === 'U1' ? ['ip' => $ip] + $d : null,
        array_keys(DISPOSITIVOS_FACIAIS),
        DISPOSITIVOS_FACIAIS
    ),
    fn($d) => $d !== null
));

/**
 * Extrai os eventos de um trecho do stream multipart do eventManager.cgi.
 * Cada evento vem no formato "Code=X;action=Y;index=N;data={...json...}".
 * Não dá pra usar boundary fixo (varia por chamada), então percorre o texto
 * procurando "Code=" e usa contagem de chaves pra achar o fim do JSON —
 * mais resiliente a variações de formatação do que um regex guloso.
 */
function extrairEventosStreamEventManager(string $raw): array {
    $eventos = [];
    $offset = 0;

    while (($pos = strpos($raw, 'Code=', $offset)) !== false) {
        $fimCode = strpos($raw, ';action=', $pos);
        if ($fimCode === false) break;
        $code = substr($raw, $pos + 5, $fimCode - $pos - 5);

        $posAction = $fimCode + 8;
        $fimAction = strpos($raw, ';index=', $posAction);
        if ($fimAction === false) break;
        $action = substr($raw, $posAction, $fimAction - $posAction);

        $posIndex = $fimAction + 7;
        $fimIndex = strpos($raw, ';data=', $posIndex);
        if ($fimIndex === false) break;

        $posData = $fimIndex + 6;
        $inicioChave = strpos($raw, '{', $posData);
        if ($inicioChave === false || $inicioChave - $posData > 5) break;

        $nivel = 0;
        $fimChave = null;
        $tamanho = strlen($raw);
        for ($i = $inicioChave; $i < $tamanho; $i++) {
            if ($raw[$i] === '{') $nivel++;
            elseif ($raw[$i] === '}') {
                $nivel--;
                if ($nivel === 0) { $fimChave = $i; break; }
            }
        }
        // JSON incompleto (stream cortado no meio de um evento) — para por aqui,
        // o que sobrou fica pra próxima leitura.
        if ($fimChave === null) break;

        $dados = json_decode(substr($raw, $inicioChave, $fimChave - $inicioChave + 1), true);
        if (is_array($dados)) {
            $eventos[] = ['code' => trim($code), 'action' => trim($action), 'data' => $dados];
        }

        $offset = $fimChave + 1;
    }

    return $eventos;
}

/**
 * Abre a conexão oficial do equipamento (cgi-bin/eventManager.cgi, com Digest
 * Auth) e "escuta" os eventos por alguns segundos, encerrando a transferência
 * manualmente depois disso (é uma API de stream ao vivo, sem parâmetro de
 * intervalo de datas — não existe endpoint de busca histórica documentado
 * para esse equipamento).
 */
function capturarEventosAoVivoDigest(string $ip, string $login, string $senha, int $duracaoSegundos, array &$logs): array {
    $url = "http://{$ip}/cgi-bin/eventManager.cgi?action=attach&codes=[All]&heartbeat=5";
    $buffer = '';
    $inicio = time();

    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_HTTPAUTH => CURLAUTH_DIGEST,
        CURLOPT_USERPWD => "{$login}:{$senha}",
        CURLOPT_CONNECTTIMEOUT => 8,
        CURLOPT_TIMEOUT => $duracaoSegundos + 10,
        CURLOPT_WRITEFUNCTION => function ($curlHandle, $dados) use (&$buffer, $inicio, $duracaoSegundos) {
            $buffer .= $dados;
            // Retornar algo diferente do tamanho recebido aborta a transferência —
            // é assim que se sai de um stream que, por natureza, nunca "termina" sozinho.
            if ((time() - $inicio) >= $duracaoSegundos) {
                return 0;
            }
            return strlen($dados);
        },
    ]);

    curl_exec($ch);
    $http_code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $curl_erro = curl_error($ch);
    curl_close($ch);

    if ($buffer === '') {
        $logs[] = "[ERRO Facial - {$ip}] Falha ao conectar (HTTP {$http_code}): {$curl_erro}";
        return [];
    }

    return extrairEventosStreamEventManager($buffer);
}

/**
 * Sincroniza um único dispositivo facial (entrada OU saída) direto para o MySQL,
 * via captura ao vivo pelos alguns segundos configurados em
 * DURACAO_CAPTURA_AO_VIVO_SEGUNDOS. Retorna true se algo falhou.
 */
function sincronizarDispositivoFacial(PDO $pdo, array $dispositivo, string $unidade, array &$logs): bool {
    $ip = $dispositivo['ip'];
    $direcao = $dispositivo['direcao'];
    $nomeDispositivo = $dispositivo['dispositivo'];

    $eventos = capturarEventosAoVivoDigest($ip, $dispositivo['login'], $dispositivo['senha'], DURACAO_CAPTURA_AO_VIVO_SEGUNDOS, $logs);
    $eventosAcesso = array_values(array_filter($eventos, fn($e) => ($e['code'] ?? '') === 'AccessControl'));

    if (empty($eventosAcesso)) {
        if (!empty($eventos) || $logs === []) {
            $logs[] = "[OK Facial {$direcao} - {$ip}] Conectado, nenhum acesso durante os " . DURACAO_CAPTURA_AO_VIVO_SEGUNDOS . "s de captura ao vivo.";
        }
        return false;
    }

    // Mapa nome-normalizado -> cadastro, e mapa auxiliar matrícula -> cadastro
    // (a API do equipamento manda o UserID, que corresponde à matrícula/"ID"
    // mostrado na tela "Eventos de Acesso" do próprio equipamento).
    $mapaExistentes = montarMapaUsuariosExistentesLocal($pdo, $unidade);
    $aliasMesclagem = resolverAliasMesclagem($pdo);
    $mapaPorMatricula = [];
    foreach ($mapaExistentes as $cad) {
        $mat = trim((string)($cad['matricula'] ?? ''));
        if ($mat !== '' && !isset($mapaPorMatricula[$mat])) {
            $mapaPorMatricula[$mat] = $cad;
        }
    }

    $stmt_check = $pdo->prepare("
        SELECT id FROM acessos_refeitorio
        WHERE usuario_nome = :nome AND dispositivo = :disp AND data_hora = :dh
        LIMIT 1
    ");
    // O reconhecimento facial às vezes dispara 2-3 vezes seguidas pra mesma
    // passagem (a pessoa fica alguns segundos parada na frente da câmera).
    // Mesmo limite de 30 minutos já usado no resto do sistema (debounce) pra
    // não contar isso como uma segunda refeição.
    $stmt_ultimo = $pdo->prepare("
        SELECT data_hora FROM acessos_refeitorio
        WHERE usuario_nome = :nome AND dispositivo = :disp
        ORDER BY data_hora DESC LIMIT 1
    ");
    $stmt_insert = $pdo->prepare("
        INSERT INTO acessos_refeitorio
        (usuario_nome, matricula, departamento, credencial_tipo, dispositivo, ponto_acesso, data_hora, status_evento, unidade)
        VALUES (:nome, :mat, :dep, :tipo, :disp, :pa, :dh, :st, :unid)
    ");

    $inseridos = 0;
    $duplicados = 0;
    $ignorados_status = 0;
    $ignorados_fora_horario = 0;
    $sem_usuario = 0;

    foreach ($eventosAcesso as $ev) {
        $d = $ev['data'];

        // Status 1 = acesso liberado nessa API (confirmado comparando com o
        // ErrorCode: exemplos com Status=1 vêm com ErrorCode=0, e vice-versa).
        if ((int)($d['Status'] ?? 0) !== 1) {
            $ignorados_status++;
            continue;
        }

        $ts = (int)($d['UTC'] ?? $d['CreateTime'] ?? 0);
        if ($ts <= 0) continue;

        if (!dentroDeJanelaRefeicaoValida($ts)) {
            $ignorados_fora_horario++;
            continue;
        }

        $userId = trim((string)($d['UserID'] ?? ''));
        $nomeEvento = garantirUtf8(trim((string)($d['CardName'] ?? '')));

        $nome = '';
        $matricula = $userId !== '' ? $userId : null;
        $departamento = 'Não Informado';

        if ($nomeEvento !== '') {
            $nome = $nomeEvento;
        } elseif ($userId !== '' && isset($mapaPorMatricula[$userId])) {
            // Equipamento não mandou o nome nesse evento (comum em reconhecimento
            // facial puro, sem cartão) — recupera pelo cadastro já conhecido
            // localmente com essa mesma matrícula/ID.
            $nome = $mapaPorMatricula[$userId]['nome'];
        }

        if ($nome === '') {
            $sem_usuario++;
            continue;
        }

        // Se essa pessoa já foi mesclada manualmente antes, usa o nome/matrícula
        // definitivos escolhidos ali, em vez do que o dispositivo mandou agora.
        $chaveAlias = normalizarNomeComparacao($nome);
        if (isset($aliasMesclagem[$chaveAlias])) {
            $alvo = $aliasMesclagem[$chaveAlias];
            $nome = $alvo['nome'];
            if (!empty($alvo['matricula'])) $matricula = $alvo['matricula'];
            if (!empty($alvo['departamento'])) $departamento = $alvo['departamento'];
        }

        $chave = normalizarNomeComparacao($nome);
        $cadastro = $mapaExistentes[$chave] ?? ($userId !== '' ? ($mapaPorMatricula[$userId] ?? null) : null);
        if ($cadastro) {
            $depCadastro = trim((string)($cadastro['departamento'] ?? ''));
            if ($depCadastro !== '') $departamento = $depCadastro;
            if ($matricula === null && !empty($cadastro['matricula'])) {
                $matricula = $cadastro['matricula'];
            }
        }

        $data_hora = converterTimestampUtcParaLocal($ts);

        $stmt_check->execute([':nome' => $nome, ':disp' => $nomeDispositivo, ':dh' => $data_hora]);
        if ($stmt_check->fetch()) {
            $duplicados++;
            continue;
        }

        $stmt_ultimo->execute([':nome' => $nome, ':disp' => $nomeDispositivo]);
        $ultimaBatida = $stmt_ultimo->fetchColumn();
        if ($ultimaBatida && abs(strtotime($data_hora) - strtotime((string)$ultimaBatida)) < 1800) {
            $duplicados++;
            continue; // scan repetido da mesma passagem, não é uma nova refeição
        }

        $stmt_insert->execute([
            ':nome' => $nome,
            ':mat'  => $matricula,
            ':dep'  => garantirUtf8($departamento),
            ':tipo' => 'Facial',
            ':disp' => $nomeDispositivo,
            ':pa'   => $direcao,
            ':dh'   => $data_hora,
            ':st'   => 'Acesso Liberado',
            ':unid' => $unidade,
        ]);
        $inseridos++;
    }

    $logs[] = "[OK Facial {$direcao} - {$ip}] Captura ao vivo de " . DURACAO_CAPTURA_AO_VIVO_SEGUNDOS . "s: "
        . "{$inseridos} inseridos, {$duplicados} duplicados, {$ignorados_status} negados/erro, "
        . "{$ignorados_fora_horario} fora da janela de refeição, {$sem_usuario} sem usuário identificado.";

    return false;
}

/**
 * Sincroniza a unidade U1 diretamente com os dois dispositivos faciais (entrada + saída).
 * Retorna true se algo falhou em algum dos dois.
 */
function sincronizarUnidadeALViaFacial(array $dispositivos_faciais_al, array &$logs): bool {
    try {
        $pdo = conectarBanco();
    } catch (Throwable $e) {
        $logs[] = "[ERRO Facial U1] Não foi possível conectar ao banco de dados: " . $e->getMessage();
        return true;
    }

    $alguma_falhou = false;
    foreach ($dispositivos_faciais_al as $dispositivo) {
        if (connection_aborted()) {
            $logs[] = "Sincronização cancelada pelo usuário antes de processar {$dispositivo['direcao']}.";
            break;
        }
        $falhouEste    = sincronizarDispositivoFacial($pdo, $dispositivo, 'U1', $logs);
        $alguma_falhou = $alguma_falhou || $falhouEste;
    }

    return $alguma_falhou;
}

// -----------------------------------------------------------------------------
// FLUXO PRINCIPAL
// -----------------------------------------------------------------------------

// 1) Precisa estar logado
if (!isset($_SESSION['logged_in']) || $_SESSION['logged_in'] !== true) {
    respond(['sucesso' => false, 'mensagem' => 'Sessão expirada. Faça login novamente.'], 401);
}

// 2) Só aceita POST
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    respond(['sucesso' => false, 'mensagem' => 'Método não permitido.'], 405);
}

// 3) CSRF (mesmo token usado nos outros formulários do index.php)
$csrf_ok = isset($_POST['csrf_token'], $_SESSION['csrf_token'])
    && hash_equals($_SESSION['csrf_token'], $_POST['csrf_token']);
if (!$csrf_ok) {
    respond(['sucesso' => false, 'mensagem' => 'Token de segurança inválido. Recarregue a página e tente novamente.'], 403);
}

// 4) Quais unidades este usuário PODE sincronizar (baseado na sessão)
//    unidade da sessão = null -> admin/operador1, pode sincronizar as duas
$unidade_sessao      = $_SESSION['unidade'] ?? null;
$unidades_permitidas = $unidade_sessao === null ? ['U1', 'U2'] : [$unidade_sessao];

// 5) Quais unidades foram SOLICITADAS pelo botão (opcional).
//    Ex.: 'U1', 'U2' ou 'U1,U2'. Se vazio, sincroniza tudo que o usuário pode.
$unidades_solicitadas_raw = strtoupper(trim((string)($_POST['unidades'] ?? '')));
$unidades_solicitadas = array_values(array_filter(
    array_map('trim', explode(',', $unidades_solicitadas_raw)),
    fn($u) => in_array($u, ['U1', 'U2'], true)
));

if (!empty($unidades_solicitadas)) {
    // Nunca deixa o usuário sincronizar uma unidade fora do que a sessão dele permite
    $unidades_para_sincronizar = array_values(array_intersect($unidades_permitidas, $unidades_solicitadas));
    if (empty($unidades_para_sincronizar)) {
        respond(['sucesso' => false, 'mensagem' => 'Você não tem permissão para sincronizar a(s) unidade(s) solicitada(s).'], 403);
    }
} else {
    $unidades_para_sincronizar = $unidades_permitidas;
}

$logs                    = [];
$alguma_falhou           = false;
$precisa_importar_csv_ba = false; // só roda o auto_import.php se U2 tiver sido sincronizada

foreach ($unidades_para_sincronizar as $unidade) {
    // Se o usuário já cancelou (botão "Parar"), não inicia mais nenhuma unidade.
    if (connection_aborted()) {
        $logs[] = "Sincronização cancelada pelo usuário antes de processar {$unidade}.";
        break;
    }

    if ($unidade === 'U1') {
        // ---------------------------------------------------------------
        // NOVO: unidade U1 agora sincroniza direto com os dispositivos
        // faciais SS 3532 MF (entrada + saída), sem passar pelo InControl.
        // ---------------------------------------------------------------
        $logs[] = "Sincronizando unidade U1 (dispositivos faciais SS 3532 MF)...";
        $falhouAL      = sincronizarUnidadeALViaFacial($dispositivos_faciais_al, $logs);
        $alguma_falhou = $alguma_falhou || $falhouAL;
        continue;
    }

    // ---------------------------------------------------------------
    // U2: mantém o fluxo antigo — CSV via servidor remoto InControl.
    // ---------------------------------------------------------------
    $precisa_importar_csv_ba = true;
    $logs[] = "Sincronizando unidade {$unidade}...";

    $url     = "http://" . IP_SERVIDOR_REMOTO_U2 . ":5000/run-sync";
    $payload = json_encode(['unidade' => $unidade]);

    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_POST, true);
    curl_setopt($ch, CURLOPT_POSTFIELDS, $payload);
    curl_setopt($ch, CURLOPT_HTTPHEADER, [
        'Content-Type: application/json',
        "X-Sync-Token: " . TOKEN_SECRETO_REMOTO_U2
    ]);
    curl_setopt($ch, CURLOPT_TIMEOUT, 600);
    curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, 10);

    // Esta é a etapa mais demorada (até 300s). Sem isso, cancelar no navegador
    // só teria efeito DEPOIS que o curl_exec() retornasse sozinho. O callback
    // de progresso é chamado periodicamente durante a transferência, então é
    // aqui que checamos se o cliente cancelou e abortamos o cURL na hora.
    curl_setopt($ch, CURLOPT_NOPROGRESS, false);
    curl_setopt($ch, CURLOPT_PROGRESSFUNCTION, function ($resource, $download_size, $downloaded, $upload_size, $uploaded) {
        return connection_aborted() ? 1 : 0; // retornar != 0 interrompe a transferência
    });

    $resposta  = curl_exec($ch);
    $curl_erro = curl_error($ch);
    $http_code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if (connection_aborted()) {
        $logs[] = "Sincronização cancelada pelo usuário durante {$unidade}.";
        break;
    }

    if ($resposta === false) {
        $alguma_falhou = true;
        $logs[] = "[ERRO {$unidade}] Não foi possível conectar ao servidor remoto (" . IP_SERVIDOR_REMOTO_U2 . ":5000): {$curl_erro}";
        continue;
    }

    if ($http_code !== 200) {
        $alguma_falhou = true;
        $logs[] = "[ERRO {$unidade}] Servidor remoto respondeu HTTP {$http_code}.";
        continue;
    }

    $json = json_decode($resposta, true);
    if (!$json || empty($json['sucesso'])) {
        $alguma_falhou = true;
        $logs[] = "[ERRO {$unidade}] " . ($json['erro'] ?? 'Erro desconhecido do servidor remoto.');
        continue;
    }

    $pasta_destino = $pasta_base_xampp . DIRECTORY_SEPARATOR . $unidade;
    if (!is_dir($pasta_destino)) {
        mkdir($pasta_destino, 0777, true);
    }

    $nome_arquivo  = basename((string)$json['nome_arquivo']); // sanitiza o nome do arquivo
    $conteudo_csv  = base64_decode((string)$json['csv_base64'], true);
    $caminho_final = $pasta_destino . DIRECTORY_SEPARATOR . $nome_arquivo;

    if ($conteudo_csv === false || file_put_contents($caminho_final, $conteudo_csv) === false) {
        $alguma_falhou = true;
        $logs[] = "[ERRO {$unidade}] Falha ao gravar o CSV em {$caminho_final}.";
        continue;
    }

    $logs[] = "[OK {$unidade}] CSV recebido: {$nome_arquivo}";
}

// Importa os CSVs baixados para o MySQL, reaproveitando o auto_import.php
// (só necessário quando a unidade U2 foi sincronizada nesta chamada — a
// unidade U1 agora grava direto no banco, sem gerar CSV).
if (connection_aborted()) {
    $logs[] = "Importação para o banco cancelada pelo usuário.";
    respond([
        'sucesso'  => false,
        'mensagem' => 'Sincronização cancelada pelo usuário.',
        'log'      => $logs
    ]);
}

if ($precisa_importar_csv_ba) {
    define('INCONTROL_SYNC_VIA_AJAX', true);
    ob_start();
    try {
        require __DIR__ . '/auto_import.php';
        $saida = trim(ob_get_clean());
        if ($saida !== '') {
            $logs[] = $saida;
        }
        if (strpos($saida, '[ERRO]') !== false) {
            $alguma_falhou = true;
        }
    } catch (Throwable $e) {
        ob_end_clean();
        $alguma_falhou = true;
        $logs[] = "[ERRO IMPORTAÇÃO] " . $e->getMessage();
    }
}

respond([
    'sucesso'  => !$alguma_falhou,
    'mensagem' => $alguma_falhou
        ? 'Sincronização concluída com erros. Veja os detalhes.'
        : 'Sincronização concluída com sucesso!',
    'log' => $logs
]);