<?php
/**
 * RECEPTOR DE EVENTOS EM TEMPO REAL — "Servidor de Envio de Eventos" (Intelbras)
 *
 * Os dois dispositivos faciais SS 3532 MF (192.0.2.10 e 192.0.2.11) são
 * configurados UMA VEZ (veja configurar_push_facial.php) pra mandar cada
 * evento de acesso direto pra cá, assim que acontece — em vez de depender de
 * alguém clicar em "Sincronizar". O botão continua existindo pra captura ao
 * vivo avulsa (ver ajax_sincronizar.php), mas o fluxo automático é este aqui.
 *
 * Formato: multipart/mixed com uma parte "info" em JSON (texto) + partes de
 * imagem (ignoradas). Documentação oficial: Intelbras > Controle de Acesso >
 * Linha de Faciais > Obtendo Eventos em Tempo Real > Servidor de Envio de
 * Eventos.
 *
 * Precisa responder HTTP 200 sempre que processar com sucesso — senão o
 * equipamento entende que falhou, guarda o evento em cache e insiste de novo.
 */

declare(strict_types=1);
error_reporting(E_ALL);
ini_set('display_errors', '0');

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/helpers.php';

function respostaFinal(int $codigoHttp): void {
    http_response_code($codigoHttp);
    echo $codigoHttp === 200 ? 'OK' : 'ERRO';
    exit;
}

// Só aceita POST vindo dos dispositivos faciais conhecidos — esse endpoint
// não tem autenticação própria (o equipamento não manda credenciais ao
// enviar eventos), então a lista de IPs é a única barreira.
$IPS_DISPOSITIVOS_PERMITIDOS = DISPOSITIVOS_FACIAIS;

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    respostaFinal(200); // responde OK mesmo assim pra não gerar retry por engano em pings/健康check
}

$ip_origem = $_SERVER['REMOTE_ADDR'] ?? '';
$origem = $IPS_DISPOSITIVOS_PERMITIDOS[$ip_origem] ?? null;
if ($origem === null) {
    error_log("[receber_evento_facial] Requisição ignorada de IP não autorizado: {$ip_origem}");
    respostaFinal(200);
}

/**
 * Extrai a parte "info" (JSON em texto) do corpo multipart/mixed enviado
 * pelo equipamento. As demais partes (imagens) são ignoradas.
 */
function extrairInfoDoMultipart(string $raw, string $boundary): ?array {
    $partes = explode('--' . $boundary, $raw);
    foreach ($partes as $parte) {
        if (stripos($parte, 'name="info"') === false && stripos($parte, 'application/json') === false) {
            continue;
        }
        $divisor = strpos($parte, "\r\n\r\n");
        if ($divisor === false) $divisor = strpos($parte, "\n\n");
        if ($divisor === false) continue;

        $corpo = trim(substr($parte, $divisor));
        $json = json_decode($corpo, true);
        if (is_array($json)) return $json;
    }
    return null;
}

// -----------------------------------------------------------------------------
// BANCO DE DADOS (mesmas credenciais do index.php)
// -----------------------------------------------------------------------------
try {
    $pdo = conectarBanco();
} catch (Throwable $e) {
    error_log('[receber_evento_facial] Falha ao conectar ao banco: ' . $e->getMessage());
    // Responde erro de propósito aqui: sem banco, o equipamento deve guardar
    // o evento em cache e tentar de novo mais tarde, em vez de perder o dado.
    respostaFinal(500);
}

// -----------------------------------------------------------------------------
// LEITURA E PARSING DO CORPO DA REQUISIÇÃO
// -----------------------------------------------------------------------------
$contentType = $_SERVER['CONTENT_TYPE'] ?? '';
if (!preg_match('/boundary="?([^";]+)"?/i', $contentType, $m)) {
    // Não é multipart — nada pra processar, mas confirma recebimento assim
    // mesmo pra não deixar o equipamento reenviando indefinidamente.
    respostaFinal(200);
}
$boundary = $m[1];

$raw = file_get_contents('php://input');
$info = extrairInfoDoMultipart($raw, $boundary);

if (!$info || empty($info['Events']) || !is_array($info['Events'])) {
    respostaFinal(200);
}

// -----------------------------------------------------------------------------
// GRAVAÇÃO DOS EVENTOS DE ACESSO
// (montarMapaUsuariosExistentesLocal e resolverAliasMesclagem vêm de helpers.php)
// -----------------------------------------------------------------------------
$direcao = $origem['direcao'];
$nomeDispositivo = $origem['dispositivo'];
$unidade = $origem['unidade'];

try {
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

    foreach ($info['Events'] as $evento) {
        if (($evento['Code'] ?? '') !== 'AccessControl') continue;
        $d = $evento['Data'] ?? [];
        if (!is_array($d)) continue;

        if ((int)($d['Status'] ?? 0) !== 1) continue; // só acesso liberado

        $ts = (int)($d['UTC'] ?? $d['CreateTime'] ?? 0);
        if ($ts <= 0) continue;
        if (!dentroDeJanelaRefeicaoValida($ts)) continue;

        $userId = trim((string)($d['UserID'] ?? ''));
        $nomeEvento = garantirUtf8(trim((string)($d['CardName'] ?? '')));

        $nome = $nomeEvento;
        if ($nome === '' && $userId !== '' && isset($mapaPorMatricula[$userId])) {
            $nome = $mapaPorMatricula[$userId]['nome'];
        }
        if ($nome === '') continue;

        $matricula = $userId !== '' ? $userId : null;
        $departamento = 'Não Informado';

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
        if ($stmt_check->fetch()) continue; // já recebido (ex.: reenvio por não ter recebido o 200 a tempo)

        $stmt_ultimo->execute([':nome' => $nome, ':disp' => $nomeDispositivo]);
        $ultimaBatida = $stmt_ultimo->fetchColumn();
        if ($ultimaBatida && abs(strtotime($data_hora) - strtotime((string)$ultimaBatida)) < 1800) {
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
    }
} catch (Throwable $e) {
    error_log('[receber_evento_facial] Erro ao gravar evento: ' . $e->getMessage());
    respostaFinal(500); // deixa o equipamento reenviar depois
}

respostaFinal(200);
