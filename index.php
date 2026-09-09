<?php
/**
 * SISTEMA ENTERPRISE DE CONTROLE DE ACESSO E REFEITÓRIO - DARK MODE MODERN
 * Versão Completa com Sincronização Automática, Leitura de Saídas, Relatórios e UX Aprimorada
 */

// -----------------------------------------------------------------------------
// 🛡️ SEGURANÇA DE SESSÃO (configurar ANTES do session_start)
// -----------------------------------------------------------------------------
$https_ativo = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
    || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');

session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'secure'   => $https_ativo, // exige HTTPS para o cookie quando disponível
    'httponly' => true,         // impede acesso ao cookie via JavaScript
    'samesite' => 'Lax',
]);
session_start();

// Timeout de inatividade (30 minutos): protege sessões esquecidas abertas
$TIMEOUT_INATIVIDADE = 1800;
if (isset($_SESSION['logged_in'], $_SESSION['ultima_atividade'])
    && (time() - $_SESSION['ultima_atividade']) > $TIMEOUT_INATIVIDADE) {
    session_unset();
    session_destroy();
    header("Location: index.php?motivo=sessao_expirada");
    exit;
}
$_SESSION['ultima_atividade'] = time();

// Headers de segurança
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: strict-origin-when-cross-origin');
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' cdn.jsdelivr.net cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline' cdn.jsdelivr.net cdnjs.cloudflare.com; font-src 'self' cdnjs.cloudflare.com; img-src 'self' data:; connect-src 'self';");
if ($https_ativo) {
    header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
}

// Token CSRF único por sessão
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

/**
 * Valida o token CSRF enviado em um POST. Encerra a requisição se inválido.
 */
function exigirCsrfValido() {
    $ok = isset($_POST['csrf_token'], $_SESSION['csrf_token'])
        && hash_equals($_SESSION['csrf_token'], $_POST['csrf_token']);
    if (!$ok) {
        http_response_code(403);
        die('Requisição inválida ou sessão expirada. Recarregue a página e tente novamente.');
    }
}

/**
 * Registra uma ação no log de auditoria (best-effort — nunca quebra o fluxo principal).
 */
function registrarAuditoria($pdo, $usuario, $acao, $detalhes = '') {
    if (!($pdo instanceof PDO)) {
        return; // conexão ainda não disponível neste ponto do fluxo (ex.: logout antecipado)
    }
    try {
        $stmt = $pdo->prepare("INSERT INTO log_auditoria (usuario, acao, detalhes, ip) VALUES (:u, :a, :d, :ip)");
        $stmt->execute([
            ':u'  => $usuario,
            ':a'  => $acao,
            ':d'  => $detalhes,
            ':ip' => $_SERVER['REMOTE_ADDR'] ?? 'desconhecido',
        ]);
    } catch (\Throwable $e) {
        error_log("Falha ao gravar auditoria: " . $e->getMessage());
    }
}

// -----------------------------------------------------------------------------
// CONFIGURAÇÃO GERAL E FUNÇÕES COMPARTILHADAS
// -----------------------------------------------------------------------------
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/helpers.php';

$MIN_REENTRADA_SEGUNDOS = 1800; // Mínimo de 30 minutos

// -----------------------------------------------------------------------------
// HELPER: FILTRO DE DEBOUNCE DE 30 MINUTOS (SEPARANDO ENTRADA E SAÍDA)
// -----------------------------------------------------------------------------
function aplicarDebounce30Minutos($lista_registros) {
    if (empty($lista_registros)) return [];

    usort($lista_registros, fn($a, $b) => strtotime($a['data_hora']) <=> strtotime($b['data_hora']));

    $ultimos_acessos_usr = [];
    $registros_filtrados = [];

    foreach ($lista_registros as $reg) {
        $usr = $reg['usuario_nome'];

        // Cartão corporativo/refeitório é usado por MUITAS pessoas diferentes
        // sob o mesmo "nome" — não dá pra tratar batidas próximas como "a
        // mesma pessoa escaneando duas vezes" (isso descartaria gente de
        // verdade usando o cartão). Só filtra duplicata de verdade: a MESMA
        // batida chegando 2x (ex.: por duas fontes de sincronização diferentes
        // gravando o mesmo evento físico), reconhecida pelo intervalo mínimo.
        if (isCartaoCorporativo($usr)) {
            $e_saida_corp = isRegistroSaida($reg['ponto_acesso'] ?? '', $reg['dispositivo'] ?? '');
            $key_corp = $usr . '_' . ($e_saida_corp ? 'SAIDA' : 'ENTRADA');
            $ts_corp = strtotime($reg['data_hora']);

            if (isset($ultimos_acessos_usr[$key_corp]) && ($ts_corp - $ultimos_acessos_usr[$key_corp]) < 2) {
                continue; // mesma batida duplicada (chegou por 2 fontes), descarta
            }
            $ultimos_acessos_usr[$key_corp] = $ts_corp;
            $registros_filtrados[] = $reg;
            continue;
        }

        $e_saida = isRegistroSaida($reg['ponto_acesso'] ?? '', $reg['dispositivo'] ?? '');
        $key = $usr . '_' . ($e_saida ? 'SAIDA' : 'ENTRADA');
        $ts_atual = strtotime($reg['data_hora']);

        // Saída não conta como refeição — não faz sentido aplicar os 20min de
        // debounce (isso existe pra não contar 2 refeições da mesma pessoa).
        // Aqui só descarta a MESMA batida chegando duplicada (<2s, ex.: 2
        // fontes de sincronização gravando o mesmo evento físico); mantém
        // toda saída de verdade, mesmo que próxima de outra — quem decide
        // qual é a saída real de cada entrada é obterHorarioSaida() (pega a
        // última dentro da janela, respeitando o limite de reentrada).
        $limite_debounce = $e_saida ? 2 : 1200; // 2s pra saída, 20min pra entrada

        if (!isset($ultimos_acessos_usr[$key])) {
            $ultimos_acessos_usr[$key] = $ts_atual;
            $registros_filtrados[] = $reg;
        } else {
            $diff = $ts_atual - $ultimos_acessos_usr[$key];
            if ($diff >= $limite_debounce) {
                $ultimos_acessos_usr[$key] = $ts_atual;
                $registros_filtrados[] = $reg;
            }
        }
    }

    usort($registros_filtrados, fn($a, $b) => strtotime($b['data_hora']) <=> strtotime($a['data_hora']));
    return $registros_filtrados;
}

// -----------------------------------------------------------------------------
// HELPER: BUSCA O HORÁRIO DE SAÍDA MAIS PRÓXIMO APÓS A ENTRADA (ATÉ 4 HORAS)
// -----------------------------------------------------------------------------
function obterHorarioSaida($usuario, $ts_entrada, $saidas_map_usr) {
    global $entradas_map_usr;
    if (!isset($saidas_map_usr[$usuario]) || empty($saidas_map_usr[$usuario])) return '--';

    // Se a pessoa bater uma NOVA entrada antes de sair, isso é uma reentrada
    // separada (regra dos 30min) — as saídas depois dela pertencem à
    // reentrada, não a esta entrada. Sem esse limite, uma saída de uma
    // reentrada mais tarde poderia ser roubada pela entrada original.
    $limite_reentrada = PHP_INT_MAX;
    if (!empty($entradas_map_usr[$usuario])) {
        foreach ($entradas_map_usr[$usuario] as $ts_prox_entrada) {
            if ($ts_prox_entrada > $ts_entrada && $ts_prox_entrada < $limite_reentrada) {
                $limite_reentrada = $ts_prox_entrada;
            }
        }
    }

    $candidatos = [];
    foreach ($saidas_map_usr[$usuario] as $ts_saida) {
        $diff = $ts_saida - $ts_entrada;
        if ($diff >= 0 && $diff <= 14400 && $ts_saida < $limite_reentrada) {
            $candidatos[] = $ts_saida;
        }
    }

    if (empty($candidatos)) return '--';

    sort($candidatos);
    // Às vezes a pessoa bate a facial da saída sem querer (ex.: 2 batidas
    // seguidas na catraca de saída) — a batida real de quando ela realmente
    // foi embora é a ÚLTIMA dentro da janela, não a primeira.
    return date('H:i:s', end($candidatos));
}

// -----------------------------------------------------------------------------
// HELPER: VALIDA SE O REGISTRO ESTÁ NO HORÁRIO PERMITIDO
// -----------------------------------------------------------------------------
function isNoHorarioValido($reg, $isentos_horario) {
    $nome = $reg['usuario_nome'];
    if (in_array($nome, $isentos_horario)) return true;
    
    $t = date('H:i:s', strtotime($reg['data_hora']));
    if ($t >= '10:20:00' && $t <= '14:30:00') return true; // Almoço
    if ($t >= '18:00:00' && $t <= '20:00:00') return true; // Janta
    if ($t >= '22:30:00' || $t <= '02:00:00') return true; // Ceia
    return false;
}

// -----------------------------------------------------------------------------
// HELPER: IDENTIFICA O TURNO
// -----------------------------------------------------------------------------
function getTurnoRefeicao($data_hora_str) {
    $time = date('H:i:s', strtotime($data_hora_str));
    if ($time >= '10:20:00' && $time <= '14:30:00') {
        return ['nome' => 'Almoço', 'cor' => 'primary', 'icone' => 'fa-utensils', 'janela' => 'almoco'];
    }
    if ($time >= '18:00:00' && $time <= '20:00:00') {
        return ['nome' => 'Janta', 'cor' => 'warning', 'icone' => 'fa-bowl-food', 'janela' => 'janta'];
    }
    if ($time >= '22:30:00' || $time <= '02:00:00') {
        return ['nome' => 'Ceia', 'cor' => 'purple', 'icone' => 'fa-moon', 'janela' => 'ceia'];
    }
    return ['nome' => 'Fora de Horário', 'cor' => 'secondary', 'icone' => 'fa-triangle-exclamation', 'janela' => null];
}

// -----------------------------------------------------------------------------
// HELPER: DIA DE REFERÊNCIA (um "dia" de refeitório vai das 10:20 de hoje até
// as 03:00 do dia seguinte — cobre almoço, janta e ceia após a meia-noite)
// -----------------------------------------------------------------------------
function getDiaReferencia($data_hora_str) {
    $t = date('H:i:s', strtotime($data_hora_str));
    if ($t < '03:00:00') {
        return date('Y-m-d', strtotime($data_hora_str . ' -1 day'));
    }
    return date('Y-m-d', strtotime($data_hora_str));
}

function getIniciais($nome) {
    $partes = explode(' ', trim($nome));
    $iniciais = strtoupper(substr($partes[0], 0, 1));
    if (count($partes) > 1) $iniciais .= strtoupper(substr(end($partes), 0, 1));
    return $iniciais;
}

// -----------------------------------------------------------------------------
// 1. AUTENTICAÇÃO E LOGIN DE USUÁRIOS POR UNIDADE
// -----------------------------------------------------------------------------
// ATENÇÃO: credenciais de EXEMPLO para fins de demonstração/portfólio.
// Senha de todas as contas abaixo: "MudarSenha123!" — troque antes de usar
// isto em qualquer ambiente real, e considere mover este array para o banco
// de dados (tabela `usuarios`) em vez de hardcoded no código-fonte.
$usuarios_sistema = [
    'admin' => [
        'senha_hash' => '$2y$10$ESUIb9OtJDUglcWviTKYqO.gFPUZVjGCS9eUy0R8.z6lJWO3f//Ce',
        'nome'  => 'Administrador',
        'role'  => 'admin' // Vê Unidade 1 e Unidade 2
    ],
    'operador1' => [
        'senha_hash' => '$2y$10$p/WTjq1N9l/epeySf6WI0uIbzzD/p9y02ftMisFtneN1gE2SLPpA2',
        'nome'  => 'Operador Um',
        'role'  => 'operador' // Vê Unidade 1 e Unidade 2
    ],
    'rh.unidade1' => [
        'senha_hash' => '$2y$10$wTce/hBOz8AEtjptRMoQb.LRl0lYuprwLoZ2TuU7N2pSF/B6FKEDq',
        'nome'    => 'RH Unidade 1',
        'role'    => 'operador',
        'unidade' => 'U1'
    ],
    'rh.unidade2' => [
        'senha_hash' => '$2y$10$RrE885rVBkyKcYSBip.39eGUWApqmE85zRYwlrT2Nk3ZgvmZLyQ02',
        'nome'    => 'RH Unidade 2',
        'role'    => 'operador',
        'unidade' => 'U2'
    ]
];

$login_erro = '';

if (isset($_GET['action']) && $_GET['action'] === 'logout') {
    if (isset($_SESSION['user_id'])) {
        registrarAuditoria($GLOBALS['pdo'] ?? null, $_SESSION['user_id'], 'Logout');
    }
    session_unset();
    session_destroy();
    header("Location: index.php");
    exit;
}

// -----------------------------------------------------------------------------
// 🛡️ BLOQUEIO DE TENTATIVAS DE LOGIN (proteção contra força bruta)
// -----------------------------------------------------------------------------
$MAX_TENTATIVAS_LOGIN = 5;
$BLOQUEIO_LOGIN_SEGUNDOS = 300; // 5 minutos

if (!isset($_SESSION['login_tentativas'])) {
    $_SESSION['login_tentativas'] = 0;
    $_SESSION['login_bloqueado_ate'] = 0;
}

$login_bloqueado = $_SESSION['login_bloqueado_ate'] > time();

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['btn_login'])) {
    if ($login_bloqueado) {
        $min_restantes = ceil(($_SESSION['login_bloqueado_ate'] - time()) / 60);
        $login_erro = "Muitas tentativas inválidas. Tente novamente em {$min_restantes} minuto(s).";
    } else {
        exigirCsrfValido();

        $user_input = trim($_POST['usuario'] ?? '');
        $pass_input = (string)($_POST['senha'] ?? '');

        $login_ok = isset($usuarios_sistema[$user_input])
            && password_verify($pass_input, $usuarios_sistema[$user_input]['senha_hash']);

        if ($login_ok) {
            $_SESSION['login_tentativas'] = 0;
            session_regenerate_id(true); // evita fixação de sessão
            $_SESSION['logged_in'] = true;
            $_SESSION['user_id']   = $user_input;
            $_SESSION['user_name'] = $usuarios_sistema[$user_input]['nome'];
            $_SESSION['user_role'] = $usuarios_sistema[$user_input]['role'];
            $_SESSION['unidade']   = $usuarios_sistema[$user_input]['unidade'] ?? null; // null = vê todas as unidades
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
            $_SESSION['auditar_login_pendente'] = true; // registrado após conectar ao banco
            header("Location: index.php");
            exit;
        } else {
            $_SESSION['login_tentativas']++;
            if ($_SESSION['login_tentativas'] >= $MAX_TENTATIVAS_LOGIN) {
                $_SESSION['login_bloqueado_ate'] = time() + $BLOQUEIO_LOGIN_SEGUNDOS;
                $_SESSION['login_tentativas'] = 0;
                $login_erro = "Muitas tentativas inválidas. Acesso bloqueado por 5 minutos.";
            } else {
                $login_erro = 'Usuário ou senha inválidos!';
            }
        }
    }
}

if (!isset($_SESSION['logged_in']) || $_SESSION['logged_in'] !== true):
?>
<!DOCTYPE html>
<html lang="pt-br">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login - GESTÃO DE CONTROLE</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css" rel="stylesheet">
    <style>
        :root { --bg-dark: #0b0f19; --card-dark: #111827; --border-dark: #1f293d; --primary-glow: #3b82f6; }
        body { background-color: var(--bg-dark); color: #f8fafc; font-family: 'Segoe UI', system-ui, sans-serif; min-height: 100vh; display: flex; align-items: center; justify-content: center; }
        .login-card { background-color: var(--card-dark); border: 1px solid var(--border-dark); border-radius: 20px; box-shadow: 0 20px 40px rgba(0,0,0,0.5); width: 100%; max-width: 420px; padding: 2.5rem; }
        .form-control-dark { background-color: #1e293b; border: 1px solid #334155; color: #f8fafc; border-radius: 10px; padding: 0.75rem 1rem; }
        .form-control-dark:focus { background-color: #1e293b; border-color: var(--primary-glow); color: #ffffff; }
    </style>
</head>
<body>
    <div class="login-card text-center">
        <div class="mb-3 text-primary fs-1"><i class="fa-solid fa-sliders"></i></div>
        <h4 class="fw-bold mb-1">GESTÃO DE CONTROLE</h4>
        <p class="text-white small mb-4" style="opacity: 0.85;">Acesse o painel administrativo</p>
        <?php if (!empty($login_erro)): ?>
            <div class="alert alert-danger py-2 px-3 small border-0 mb-4"><?= htmlspecialchars($login_erro) ?></div>
        <?php endif; ?>
        <?php if (isset($_GET['motivo']) && $_GET['motivo'] === 'sessao_expirada'): ?>
            <div class="alert alert-warning py-2 px-3 small border-0 mb-4">Sua sessão expirou por inatividade. Faça login novamente.</div>
        <?php endif; ?>
        <form method="POST" action="index.php">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
            <div class="text-start mb-3">
                <label class="form-label small fw-semibold text-secondary">Usuário</label>
                <input type="text" name="usuario" class="form-control form-control-dark" required autofocus placeholder="Ex: admin ou operador1" <?= $login_bloqueado ? 'disabled' : '' ?>>
            </div>
            <div class="text-start mb-4">
                <label class="form-label small fw-semibold text-secondary">Senha</label>
                <div class="input-group">
                    <input type="password" name="senha" id="loginSenha" class="form-control form-control-dark" style="border-top-right-radius: 0; border-bottom-right-radius: 0;" required <?= $login_bloqueado ? 'disabled' : '' ?>>
                    <button class="btn btn-outline-secondary" type="button" style="border-color: #334155; border-top-right-radius: 10px; border-bottom-right-radius: 10px;" onclick="toggleSenha('loginSenha', this)">
                        <i class="fa-solid fa-eye text-secondary"></i>
                    </button>
                </div>
            </div>
            <button type="submit" name="btn_login" class="btn btn-primary w-100 fw-semibold py-2" <?= $login_bloqueado ? 'disabled' : '' ?>>Entrar</button>
        </form>
    </div>

    <script>
        function toggleSenha(inputId, btn) {
            const input = document.getElementById(inputId);
            const icon = btn.querySelector('i');
            if (input.type === 'password') {
                input.type = 'text';
                icon.classList.remove('fa-eye');
                icon.classList.add('fa-eye-slash');
            } else {
                input.type = 'password';
                icon.classList.remove('fa-eye-slash');
                icon.classList.add('fa-eye');
            }
        }
    </script>
</body>
</html>
<?php exit; endif;

$is_admin = ($_SESSION['user_role'] ?? 'operador') === 'admin';

// -----------------------------------------------------------------------------
// 2. BANCO DE DADOS E CONEXÃO
// -----------------------------------------------------------------------------
try {
    $pdo = conectarBanco();
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $pdo->exec("CREATE DATABASE IF NOT EXISTS `" . DB_NAME . "` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;");
    $pdo->exec("USE `" . DB_NAME . "`;");
    $pdo->exec("SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci;");

    $sql_table = "CREATE TABLE IF NOT EXISTS `acessos_refeitorio` (
        `id` INT AUTO_INCREMENT PRIMARY KEY,
        `usuario_nome` VARCHAR(255) NOT NULL,
        `matricula` VARCHAR(50) DEFAULT NULL,
        `departamento` VARCHAR(100) DEFAULT 'Não Informado',
        `credencial_tipo` VARCHAR(50) DEFAULT 'Facial',
        `dispositivo` VARCHAR(100) NOT NULL,
        `ponto_acesso` VARCHAR(100) DEFAULT NULL,
        `data_hora` DATETIME NOT NULL,
        `status_evento` VARCHAR(50) DEFAULT 'Acesso Liberado',
        `unidade` VARCHAR(10) DEFAULT 'U1',
        `criado_em` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX `idx_usuario_dh` (`usuario_nome`, `data_hora`),
        INDEX `idx_data_hora` (`data_hora`),
        INDEX `idx_departamento` (`departamento`),
        INDEX `idx_unidade` (`unidade`)
    ) ENGINE=InnoDB;";
    $pdo->exec($sql_table);

    try {
        $pdo->exec("ALTER TABLE `acessos_refeitorio` ADD COLUMN `unidade` VARCHAR(10) DEFAULT 'U1' AFTER `status_evento` text");
    } catch (Exception $e) {}
    try {
        $pdo->exec("ALTER TABLE `acessos_refeitorio` ADD INDEX `idx_unidade` (`unidade`)");
    } catch (Exception $e) {}

    $sql_excecoes = "CREATE TABLE IF NOT EXISTS `reentrada_excecoes` (
        `id` INT AUTO_INCREMENT PRIMARY KEY,
        `usuario_nome` VARCHAR(255) NOT NULL UNIQUE,
        `tipo_isencao` VARCHAR(50) DEFAULT 'total',
        `motivo` VARCHAR(255) DEFAULT 'Isenção Autorizada',
        `criado_em` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB;";
    $pdo->exec($sql_excecoes);

    try {
        $pdo->exec("ALTER TABLE `reentrada_excecoes` ADD COLUMN `tipo_isencao` VARCHAR(50) DEFAULT 'total' AFTER `usuario_nome`");
    } catch (Exception $e) {}

    $sql_auditoria = "CREATE TABLE IF NOT EXISTS `log_auditoria` (
        `id` INT AUTO_INCREMENT PRIMARY KEY,
        `usuario` VARCHAR(100) NOT NULL,
        `acao` VARCHAR(150) NOT NULL,
        `detalhes` TEXT,
        `ip` VARCHAR(45) DEFAULT NULL,
        `criado_em` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX `idx_criado_em` (`criado_em`)
    ) ENGINE=InnoDB;";
    $pdo->exec($sql_auditoria);

    // Guarda um histórico de cada mesclagem de pessoas duplicadas, pra permitir
    // conferir/reverter manualmente se algum dia juntarem os nomes errados.
    $sql_mesclagens = "CREATE TABLE IF NOT EXISTS `pessoas_mescladas_log` (
        `id` INT AUTO_INCREMENT PRIMARY KEY,
        `executado_por` VARCHAR(100) NOT NULL,
        `nome_principal` VARCHAR(255) NOT NULL,
        `matricula_final` VARCHAR(50) DEFAULT NULL,
        `departamento_final` VARCHAR(100) DEFAULT NULL,
        `nomes_mesclados` TEXT NOT NULL,
        `registros_afetados` INT DEFAULT 0,
        `criado_em` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB;";
    $pdo->exec($sql_mesclagens);

} catch (PDOException $e) {
    error_log("Erro de conexão MySQL: " . $e->getMessage());
    http_response_code(500);
    die("Não foi possível conectar ao banco de dados. Tente novamente em instantes ou contate o suporte.");
}

function getQueryString($override = []) {
    $params = array_merge($_GET, $override);
    return http_build_query($params);
}

if (!empty($_SESSION['auditar_login_pendente'])) {
    registrarAuditoria($pdo, $_SESSION['user_id'], 'Login realizado');
    unset($_SESSION['auditar_login_pendente']);
}

// -----------------------------------------------------------------------------
// 3. ISENÇÕES PERSONALIZADAS (ADMIN) E AUDITORIA
// -----------------------------------------------------------------------------
$msg_success = '';

if ($is_admin && $_SERVER['REQUEST_METHOD'] === 'POST' && (isset($_POST['btn_add_excecao']) || isset($_POST['btn_del_excecao']))) {
    exigirCsrfValido();

    if (isset($_POST['btn_add_excecao'])) {
        $nome_excecao   = trim($_POST['nome_usuario_excecao'] ?? '');
        $tipo_excecao   = trim($_POST['tipo_isencao'] ?? 'total');
        $motivo_excecao = trim($_POST['motivo_excecao'] ?? 'Isenção Autorizada');

        $tipos_validos = ['total', 'horario_apenas', 'reentrada_apenas'];
        if (!in_array($tipo_excecao, $tipos_validos)) {
            $tipo_excecao = 'total';
        }

        if (!empty($nome_excecao)) {
            $stmt = $pdo->prepare("INSERT INTO reentrada_excecoes (usuario_nome, tipo_isencao, motivo) 
                                   VALUES (:nome, :tipo, :motivo) 
                                   ON DUPLICATE KEY UPDATE tipo_isencao = :tipo, motivo = :motivo");
            $stmt->execute([':nome' => $nome_excecao, ':tipo' => $tipo_excecao, ':motivo' => $motivo_excecao]);
            $msg_success = "Isenção configurada com sucesso para <strong>".htmlspecialchars($nome_excecao)."</strong>!";
            registrarAuditoria($pdo, $_SESSION['user_id'], 'Isenção Configurada', "Usuário: {$nome_excecao} | Tipo: {$tipo_excecao} | Motivo: {$motivo_excecao}");
        }
    }
    if (isset($_POST['btn_del_excecao'])) {
        $id_excecao = (int)($_POST['excecao_id'] ?? 0);
        if ($id_excecao > 0) {
            $stmt = $pdo->prepare("DELETE FROM reentrada_excecoes WHERE id = :id");
            $stmt->execute([':id' => $id_excecao]);
            $msg_success = "Isenção removida com sucesso!";
            registrarAuditoria($pdo, $_SESSION['user_id'], 'Isenção Removida', "ID: {$id_excecao}");
        }
    }
}

// -----------------------------------------------------------------------------
// 3b. MESCLAGEM DE PESSOAS DUPLICADAS (ADMIN)
// O reconhecimento facial às vezes grava a mesma pessoa com nomes diferentes
// (nome truncado pelo equipamento, matrícula ausente em parte das batidas etc).
// Aqui o admin escolhe 2+ nomes que são a mesma pessoa e qual deles é o
// "principal" — todo o histórico dos outros nomes passa a usar o nome,
// matrícula e departamento do principal.
// -----------------------------------------------------------------------------
$msg_mesclagem = '';
$erro_mesclagem = '';

if ($is_admin && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['btn_mesclar_pessoas'])) {
    exigirCsrfValido();

    $nome_principal = trim($_POST['nome_principal'] ?? '');
    $nomes_selecionados = array_map('trim', (array)($_POST['nomes_mesclar'] ?? []));
    $nomes_selecionados = array_values(array_unique(array_filter($nomes_selecionados, fn($n) => $n !== '')));

    if ($nome_principal === '' || count($nomes_selecionados) < 2 || !in_array($nome_principal, $nomes_selecionados, true)) {
        $erro_mesclagem = "Selecione pelo menos 2 pessoas e marque qual delas é a principal.";
    } else {
        // Os dados finais (matrícula/departamento) vêm do registro mais recente
        // do nome escolhido como principal — nunca de input livre do formulário,
        // pra não haver risco de o cliente forjar esses valores. Se o principal
        // não tiver matrícula/departamento preenchidos (comum quando o nome
        // "certo" foi justamente o que ficou sem esses dados), cai pro valor
        // não vazio mais recente entre TODOS os nomes que estão sendo mesclados,
        // pra mesclagem nunca apagar uma matrícula que já existia.
        $stmt_dados_principal = $pdo->prepare("
            SELECT matricula, departamento FROM acessos_refeitorio
            WHERE usuario_nome = :nome
            ORDER BY data_hora DESC, id DESC
            LIMIT 1
        ");
        $stmt_dados_principal->execute([':nome' => $nome_principal]);
        $dados_principal = $stmt_dados_principal->fetch(PDO::FETCH_ASSOC);

        if (!$dados_principal) {
            $erro_mesclagem = "Não foi possível encontrar registros para o nome principal selecionado.";
        } else {
            $matricula_final = trim((string)($dados_principal['matricula'] ?? ''));
            $departamento_final = trim((string)($dados_principal['departamento'] ?? ''));

            if ($matricula_final === '' || $departamento_final === '') {
                $placeholders = implode(',', array_fill(0, count($nomes_selecionados), '?'));
                $stmt_fallback = $pdo->prepare("
                    SELECT matricula, departamento FROM acessos_refeitorio
                    WHERE usuario_nome IN ($placeholders)
                    ORDER BY data_hora DESC, id DESC
                ");
                $stmt_fallback->execute($nomes_selecionados);
                foreach ($stmt_fallback->fetchAll(PDO::FETCH_ASSOC) as $candidato) {
                    if ($matricula_final === '') {
                        $matricula_final = trim((string)($candidato['matricula'] ?? ''));
                    }
                    if ($departamento_final === '') {
                        $departamento_final = trim((string)($candidato['departamento'] ?? ''));
                    }
                    if ($matricula_final !== '' && $departamento_final !== '') break;
                }
            }

            $matricula_final = $matricula_final !== '' ? $matricula_final : null;
            $departamento_final = $departamento_final !== '' ? $departamento_final : 'Não Informado';

            $stmt_merge = $pdo->prepare("
                UPDATE acessos_refeitorio
                SET usuario_nome = :nome_final, matricula = :mat_final, departamento = :dep_final
                WHERE usuario_nome = :nome_origem
            ");

            $pdo->beginTransaction();
            $total_afetados = 0;
            try {
                foreach ($nomes_selecionados as $nome_origem) {
                    $stmt_merge->execute([
                        ':nome_final'  => $nome_principal,
                        ':mat_final'   => $matricula_final,
                        ':dep_final'   => $departamento_final,
                        ':nome_origem' => $nome_origem,
                    ]);
                    $total_afetados += $stmt_merge->rowCount();
                }

                $stmt_log = $pdo->prepare("
                    INSERT INTO pessoas_mescladas_log
                    (executado_por, nome_principal, matricula_final, departamento_final, nomes_mesclados, registros_afetados)
                    VALUES (:por, :principal, :mat, :dep, :nomes, :qtd)
                ");
                $stmt_log->execute([
                    ':por'       => $_SESSION['user_id'],
                    ':principal' => $nome_principal,
                    ':mat'       => $matricula_final,
                    ':dep'       => $departamento_final,
                    ':nomes'     => implode(' | ', $nomes_selecionados),
                    ':qtd'       => $total_afetados,
                ]);

                $pdo->commit();

                $msg_mesclagem = "Mesclagem concluída! <strong>{$total_afetados} registros</strong> agora unificados sob "
                    . "<strong>" . htmlspecialchars($nome_principal) . "</strong>.";
                registrarAuditoria(
                    $pdo,
                    $_SESSION['user_id'],
                    'Mesclagem de Pessoas',
                    "Principal: {$nome_principal} | Mesclados: " . implode(', ', $nomes_selecionados) . " | Registros afetados: {$total_afetados}"
                );
            } catch (Throwable $e) {
                $pdo->rollBack();
                $erro_mesclagem = "Falha ao mesclar os registros: " . $e->getMessage();
            }
        }
    }
}

$lista_excecoes_db = $pdo->query("SELECT * FROM reentrada_excecoes ORDER BY usuario_nome ASC")->fetchAll(PDO::FETCH_ASSOC);

$lista_auditoria = [];
if ($is_admin) {
    $lista_auditoria = $pdo->query("SELECT * FROM log_auditoria ORDER BY criado_em DESC LIMIT 100")->fetchAll(PDO::FETCH_ASSOC);
}

$isentos_horario   = [];
$isentos_reentrada = [];

foreach ($lista_excecoes_db as $e_row) {
    $tipo = $e_row['tipo_isencao'] ?? 'total';
    if ($tipo === 'total' || $tipo === 'horario_apenas') {
        $isentos_horario[] = $e_row['usuario_nome'];
    }
    if ($tipo === 'total' || $tipo === 'reentrada_apenas') {
        $isentos_reentrada[] = $e_row['usuario_nome'];
    }
}

// -----------------------------------------------------------------------------
// 4. IMPORTAÇÃO MANUAL - CSV INTELBRAS + XLSX UnlockRecord
// (garantirUtf8 e normalizarNomeComparacao vêm de helpers.php)
// -----------------------------------------------------------------------------

/**
 * Leitor XLSX nativo, sem depender de PhpSpreadsheet.
 * Lê a primeira planilha e suporta strings, inline strings e números.
 */
function lerXlsxUnlockRecord($arquivo) {
    if (!class_exists('ZipArchive')) {
        throw new RuntimeException('A extensão PHP ZipArchive não está habilitada no servidor.');
    }
    if (!class_exists('SimpleXMLElement')) {
        throw new RuntimeException('A extensão PHP SimpleXML não está habilitada no servidor.');
    }

    $zip = new ZipArchive();
    if ($zip->open($arquivo) !== true) {
        throw new RuntimeException('Não foi possível abrir o arquivo XLSX.');
    }

    $sharedStrings = [];
    $ssXml = $zip->getFromName('xl/sharedStrings.xml');
    if ($ssXml !== false) {
        $ss = simplexml_load_string($ssXml);
        if ($ss !== false) {
            $ns = $ss->getNamespaces(true);
            $mainNs = $ns[''] ?? null;
            if ($mainNs) {
                $ss->registerXPathNamespace('x', $mainNs);
                foreach ($ss->xpath('//x:si') as $si) {
                    $texto = '';
                    foreach ($si->xpath('.//x:t') as $t) {
                        $texto .= (string)$t;
                    }
                    $sharedStrings[] = $texto;
                }
            }
        }
    }

    $sheetXml = $zip->getFromName('xl/worksheets/sheet1.xml');
    if ($sheetXml === false) {
        // Fallback para arquivos que possuem a primeira planilha em outro caminho.
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $nomeEntrada = $zip->getNameIndex($i);
            if (preg_match('#^xl/worksheets/sheet\d+\.xml$#', $nomeEntrada)) {
                $sheetXml = $zip->getFromIndex($i);
                break;
            }
        }
    }
    if ($sheetXml === false) {
        $zip->close();
        throw new RuntimeException('A planilha XLSX não possui uma worksheet válida.');
    }

    $sheet = simplexml_load_string($sheetXml);
    if ($sheet === false) {
        $zip->close();
        throw new RuntimeException('Não foi possível interpretar a estrutura XML da planilha.');
    }

    $ns = $sheet->getNamespaces(true);
    $mainNs = $ns[''] ?? null;
    if (!$mainNs) {
        $zip->close();
        throw new RuntimeException('Namespace da planilha XLSX não encontrado.');
    }
    $sheet->registerXPathNamespace('x', $mainNs);

    $linhas = [];
    foreach ($sheet->xpath('//x:sheetData/x:row') as $rowXml) {
        // O registro do prefixo de namespace feito em $sheet não é herdado
        // pelos elementos retornados por xpath() (cada SimpleXMLElement tem
        // sua própria tabela de prefixos) — sem isso, TODA linha falha
        // silenciosamente com "Undefined namespace prefix" e o import inteiro
        // retorna vazio.
        $rowXml->registerXPathNamespace('x', $mainNs);
        $linha = [];
        foreach ($rowXml->xpath('./x:c') as $cell) {
            $ref = (string)$cell['r'];
            if ($ref === '') continue;

            preg_match('/^([A-Z]+)(\d+)$/i', $ref, $m);
            if (empty($m)) continue;
            $colunas = strtoupper($m[1]);

            $valor = '';
            $tipo = (string)$cell['t'];

            if ($tipo === 's') {
                $idx = isset($cell->v) ? (int)$cell->v : -1;
                $valor = ($idx >= 0 && isset($sharedStrings[$idx])) ? $sharedStrings[$idx] : '';
            } elseif ($tipo === 'inlineStr') {
                foreach ($cell->xpath('.//x:t') as $t) $valor .= (string)$t;
            } elseif ($tipo === 'str') {
                $valor = isset($cell->v) ? (string)$cell->v : '';
            } else {
                $valor = isset($cell->v) ? (string)$cell->v : '';
            }

            $linha[$colunas] = trim($valor);
        }
        if (!empty($linha)) $linhas[] = $linha;
    }

    $zip->close();
    return $linhas;
}

/**
 * Converte data/hora do UnlockRecord para DATETIME do MySQL.
 * O formato atual exportado é dd-mm-YYYY HH:ii:ss.
 */
function converterDataUnlockRecord($valor) {
    $valor = trim((string)$valor);
    if ($valor === '') return false;

    $formatos = [
        'd-m-Y H:i:s',
        'd/m/Y H:i:s',
        'Y-m-d H:i:s',
        'd-m-Y H:i',
        'd/m/Y H:i',
        'Y-m-d H:i'
    ];

    foreach ($formatos as $formato) {
        $dt = DateTime::createFromFormat($formato, $valor);
        if ($dt instanceof DateTime) {
            $erros = DateTime::getLastErrors();
            if ($erros === false || ($erros['warning_count'] === 0 && $erros['error_count'] === 0)) {
                return $dt->format('Y-m-d H:i:s');
            }
        }
    }

    $ts = strtotime($valor);
    return $ts ? date('Y-m-d H:i:s', $ts) : false;
}

/**
 * Obtém os dados já cadastrados para cada usuário.
 * O registro mais recente é usado como fonte para preencher campos ausentes
 * do arquivo UnlockRecord (matrícula, departamento, credencial e nome oficial).
 */
function montarMapaUsuariosExistentes($pdo) {
    $mapa = [];
    $stmt = $pdo->query("
        SELECT usuario_nome, matricula, departamento, credencial_tipo
        FROM acessos_refeitorio
        WHERE usuario_nome IS NOT NULL AND usuario_nome <> ''
        ORDER BY data_hora DESC, id DESC
    ");

    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $chave = normalizarNomeComparacao($row['usuario_nome']);
        if ($chave === '' || isset($mapa[$chave])) continue;

        $mapa[$chave] = [
            'nome' => $row['usuario_nome'],
            'matricula' => $row['matricula'] ?? '',
            'departamento' => $row['departamento'] ?? '',
            'credencial_tipo' => $row['credencial_tipo'] ?? ''
        ];
    }

    return $mapa;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['arquivo_importacao'])) {
    exigirCsrfValido();

    $file = $_FILES['arquivo_importacao'];
    $MAX_TAMANHO_IMPORTACAO = 80 * 1024 * 1024; // 80 MB
    $nomeArquivo = $file['name'] ?? '';
    $extensao = strtolower(pathinfo($nomeArquivo, PATHINFO_EXTENSION));

    $extensoesAceitas = ['csv', 'xlsx'];

    if ($file['error'] !== UPLOAD_ERR_OK) {
        $msg_success = '';
        $motivoUpload = ($file['error'] === UPLOAD_ERR_INI_SIZE || $file['error'] === UPLOAD_ERR_FORM_SIZE)
            ? ' O arquivo é maior do que o limite configurado no servidor (upload_max_filesize/post_max_size do PHP) — isso precisa ser ajustado na configuração do servidor, não dá pra contornar só pelo sistema.'
            : '';
        $erro_importacao = "❌ Falha no upload do arquivo (código {$file['error']}).{$motivoUpload}";
    } elseif (!in_array($extensao, $extensoesAceitas, true)) {
        $erro_importacao = "❌ Formato não suportado. Envie um arquivo .CSV ou .XLSX.";
    } elseif ($file['size'] > $MAX_TAMANHO_IMPORTACAO) {
        $erro_importacao = "❌ Arquivo excede o limite de 80MB.";
    } elseif (!is_uploaded_file($file['tmp_name'])) {
        $erro_importacao = "❌ Upload inválido ou arquivo não recebido pelo servidor.";
    } else {
        try {
            $eventos_brutos = [];
            $tipo_importacao = '';

            if ($extensao === 'csv') {
                $tipo_importacao = 'CSV Intelbras';
                $handle = fopen($file['tmp_name'], 'r');

                if ($handle === false) {
                    throw new RuntimeException('Não foi possível abrir o arquivo CSV.');
                }

                // Cabeçalho do formato Intelbras atual.
                fgetcsv($handle, 5000, ";");

                while (($row = fgetcsv($handle, 5000, ";")) !== false) {
                    if (count($row) < 12) continue;

                    // CSVs Intelbras/Excel podem vir em Windows-1252/ISO-8859-1.
                    $row = array_map('garantirUtf8', $row);

                    $nome = trim($row[0] ?? '');
                    $dh = trim($row[11] ?? '');
                    $disp = trim($row[9] ?? '');
                    $ponto = trim($row[10] ?? '');
                    $status = trim($row[12] ?? '');

                    if ($nome === '' || $dh === '') continue;

                    $dataMysql = converterDataUnlockRecord($dh);
                    if ($dataMysql === false) continue;

                    $eventos_brutos[] = [
                        'nome_original' => $nome,
                        'nome' => $nome,
                        'matricula' => trim($row[3] ?? ''),
                        'departamento' => trim($row[4] ?? ''),
                        'tipo' => trim($row[5] ?? '') ?: 'Facial',
                        'dispositivo' => $disp ?: 'InControl / Intelbras',
                        'ponto_acesso' => $ponto,
                        'data_hora' => $dataMysql,
                        'status' => $status
                    ];
                }

                fclose($handle);
            } else {
                $tipo_importacao = 'XLSX UnlockRecord';
                $linhas = lerXlsxUnlockRecord($file['tmp_name']);

                if (empty($linhas)) {
                    throw new RuntimeException('A planilha XLSX está vazia.');
                }

                // O UnlockRecord exporta exatamente estas colunas:
                // Método de abertura | ID | Usuário | Cartão | Ramal | Status |
                // Info Passagem | Direção | Nr. Porta | Horário
                foreach ($linhas as $indice => $row) {
                    if ($indice === 0) continue; // cabeçalho

                    $nome = trim($row['C'] ?? '');
                    $metodo = trim($row['A'] ?? '');
                    $status = trim($row['F'] ?? '');
                    $direcao = trim($row['H'] ?? '');
                    $porta = trim($row['I'] ?? '');
                    $horario = trim($row['J'] ?? '');
                    $idUnlock = trim($row['B'] ?? '');
                    $cartao = trim($row['D'] ?? '');
                    $infoPassagem = trim($row['G'] ?? '');

                    if ($nome === '' || $horario === '') continue;

                    $dataMysql = converterDataUnlockRecord($horario);
                    if ($dataMysql === false) continue;

                    $eSaida = preg_match('/SA[IÍ]DA|EXIT|OUT/i', $direcao) === 1;

                    $ponto = $porta !== '' ? $porta : 'Porta não informada';
                    if ($eSaida) {
                        $ponto .= ' - Saída';
                    } else {
                        $ponto .= ' - Entrada';
                    }

                    $dispositivo = 'UnlockRecord';
                    if ($idUnlock !== '') {
                        $dispositivo .= ' #' . $idUnlock;
                    }

                    $eventos_brutos[] = [
                        'nome_original' => $nome,
                        'nome' => $nome,
                        'matricula' => '', // será preenchida pelo cadastro existente quando houver correspondência
                        'departamento' => '',
                        'tipo' => (stripos($metodo, 'cart') !== false)
                            ? 'Cartão'
                            : ((stripos($metodo, 'face') !== false) ? 'Facial' : ($metodo ?: 'Não Informado')),
                        'dispositivo' => $dispositivo,
                        'ponto_acesso' => $ponto . ($infoPassagem !== '' ? ' | ' . $infoPassagem : ''),
                        'data_hora' => $dataMysql,
                        'status' => (strcasecmp($status, 'Sucesso') === 0) ? 'Acesso Liberado' : ($status ?: 'Acesso Liberado'),
                        'direcao' => $direcao,
                        'cartao' => $cartao
                    ];
                }
            }

            if (empty($eventos_brutos)) {
                throw new RuntimeException('Nenhum registro válido foi encontrado no arquivo.');
            }

            // Ordena cronologicamente antes da gravação.
            usort($eventos_brutos, fn($a, $b) => strtotime($a['data_hora']) <=> strtotime($b['data_hora']));

            // Bate o nome do arquivo com o cadastro já existente.
            // Assim, se o XLSX não tiver matrícula/departamento, esses campos
            // são herdados do último cadastro conhecido daquela pessoa.
            $mapaUsuarios = montarMapaUsuariosExistentes($pdo);

            // Se essa pessoa já foi mesclada manualmente antes (tela
            // "Duplicados"), o nome antigo não existe mais em $mapaUsuarios
            // (foi reescrito pro nome definitivo) — sem resolver o alias
            // aqui, reimportar um arquivo com o nome antigo recria a
            // duplicata do zero, desfazendo a mesclagem.
            $aliasMesclagemImport = resolverAliasMesclagem($pdo);

            $stmt_check_exact = $pdo->prepare("
                SELECT id
                FROM acessos_refeitorio
                WHERE usuario_nome = :nome
                  AND dispositivo = :disp
                  AND data_hora = :dh
                LIMIT 1
            ");

            $stmt_insert = $pdo->prepare("
                INSERT INTO acessos_refeitorio
                (usuario_nome, matricula, departamento, credencial_tipo, dispositivo, ponto_acesso, data_hora, status_evento, unidade)
                VALUES (:nome, :mat, :dep, :tipo, :disp, :pa, :dh, :st, :unid)
            ");

            $inseridos = 0;
            $ignoradosStatus = 0;
            $duplicados = 0;
            $correspondencias = 0;
            $semCadastro = 0;
            // Quem tem unidade fixa na sessão (rh.unidade1/rh.unidade2) sempre importa pra
            // ela mesma. Admin/operador1 (que veem as duas) PRECISAM escolher
            // no formulário — sem isso, defaultar pra 'U1' faz arquivo da Unidade 2
            // ser gravado como se fosse Unidade 1 (bug real já visto em produção).
            if (!empty($_SESSION['unidade'])) {
                $unidade_import = $_SESSION['unidade'];
            } else {
                $unidade_import = strtoupper(trim($_POST['unidade_importacao'] ?? ''));
                if (!in_array($unidade_import, ['U1', 'U2'], true)) {
                    throw new RuntimeException('Selecione a unidade (AL ou BA) antes de importar o arquivo.');
                }
            }

            foreach ($eventos_brutos as $ev) {
                $statusNormalizado = mb_strtolower(trim((string)$ev['status']), 'UTF-8');

                // CSV antigo usa "Acesso Liberado"; UnlockRecord usa "Sucesso".
                $statusPermitido = in_array($statusNormalizado, [
                    'acesso liberado',
                    'sucesso',
                    'success'
                ], true);

                if (!$statusPermitido) {
                    $ignoradosStatus++;
                    continue;
                }

                $nomeParaBusca = $ev['nome_original'];
                $chaveAliasImport = normalizarNomeComparacao($nomeParaBusca);
                if (isset($aliasMesclagemImport[$chaveAliasImport])) {
                    $nomeParaBusca = $aliasMesclagemImport[$chaveAliasImport]['nome'];
                }

                $chaveNome = normalizarNomeComparacao($nomeParaBusca);
                $cadastro = $mapaUsuarios[$chaveNome] ?? null;

                if ($cadastro) {
                    // Mantém o nome já consolidado no sistema.
                    $nomeFinal = $cadastro['nome'];
                    $matriculaFinal = trim((string)$ev['matricula']) !== ''
                        ? trim((string)$ev['matricula'])
                        : trim((string)$cadastro['matricula']);
                    $departamentoFinal = trim((string)$ev['departamento']) !== ''
                        ? trim((string)$ev['departamento'])
                        : trim((string)$cadastro['departamento']);
                    $tipoFinal = trim((string)$ev['tipo']) !== ''
                        ? trim((string)$ev['tipo'])
                        : trim((string)$cadastro['credencial_tipo']);

                    $correspondencias++;
                } else {
                    $nomeFinal = $nomeParaBusca;
                    $matriculaFinal = trim((string)$ev['matricula']);
                    $departamentoFinal = trim((string)$ev['departamento']);
                    $tipoFinal = trim((string)$ev['tipo']);
                    $semCadastro++;
                }

                $matriculaFinal = $matriculaFinal !== '' ? $matriculaFinal : null;
                $departamentoFinal = $departamentoFinal !== '' ? $departamentoFinal : 'Não Informado';
                $tipoFinal = $tipoFinal !== '' ? $tipoFinal : 'Não Informado';

                // Blindagem final: nenhum texto inválido em UTF-8 chega ao MySQL.
                $nomeFinal = garantirUtf8($nomeFinal);
                $matriculaFinal = garantirUtf8($matriculaFinal);
                $departamentoFinal = garantirUtf8($departamentoFinal);
                $tipoFinal = garantirUtf8($tipoFinal);
                $dispositivoFinal = garantirUtf8($ev['dispositivo']);
                $pontoAcessoFinal = garantirUtf8($ev['ponto_acesso']);

                // A unidade segue o usuário logado, exatamente como a importação CSV atual.
                $stmt_check_exact->execute([
                    ':nome' => $nomeFinal,
                    ':disp' => $dispositivoFinal,
                    ':dh' => $ev['data_hora']
                ]);

                if ($stmt_check_exact->fetch()) {
                    $duplicados++;
                    continue;
                }

                $stmt_insert->execute([
                    ':nome' => $nomeFinal,
                    ':mat' => $matriculaFinal,
                    ':dep' => $departamentoFinal,
                    ':tipo' => $tipoFinal,
                    ':disp' => $dispositivoFinal,
                    ':pa' => $pontoAcessoFinal,
                    ':dh' => $ev['data_hora'],
                    ':st' => 'Acesso Liberado',
                    ':unid' => $unidade_import
                ]);

                $inseridos++;
            }

            $msg_success =
                "Importação concluída! <strong>{$inseridos} novos registros</strong> inseridos."
                . " <span class='d-block small mt-1'>"
                . "Correspondências com cadastro: {$correspondencias} • "
                . "Duplicados: {$duplicados} • "
                . "Ignorados por status: {$ignoradosStatus} • "
                . "Sem cadastro anterior: {$semCadastro}"
                . "</span>";

            registrarAuditoria(
                $pdo,
                $_SESSION['user_id'],
                'Importação ' . $tipo_importacao,
                "Arquivo: {$nomeArquivo} | Inseridos: {$inseridos} | Correspondências: {$correspondencias} | Duplicados: {$duplicados} | Sem cadastro: {$semCadastro}"
            );

        } catch (\Throwable $e) {
            error_log("Erro na importação {$nomeArquivo}: " . $e->getMessage());
            $erro_importacao = "❌ Não foi possível importar o arquivo. Verifique o formato e tente novamente, ou contate o suporte técnico.";
        }
    }
}

// -----------------------------------------------------------------------------
// 5. FILTROS DE PESQUISA E CONSULTA BASE
// -----------------------------------------------------------------------------
$search       = trim($_GET['q'] ?? '');
$filtro_depto = trim($_GET['depto'] ?? '');
$filtro_disp  = trim($_GET['disp'] ?? '');
$data_inicio  = $_GET['data_inicio'] ?? '';
$data_fim     = $_GET['data_fim'] ?? '';
$filtro_hora  = isset($_GET['hora']) && $_GET['hora'] !== '' ? (int)$_GET['hora'] : null;
$aba_atual    = $_GET['aba'] ?? 'no_horario';

$filtro_refeicoes = $_GET['refeicoes'] ?? [];
if (!is_array($filtro_refeicoes)) {
    $filtro_refeicoes = array_filter(explode(',', $filtro_refeicoes));
}

$sql_cond_horario_padrao = "
(
    (TIME(a.data_hora) >= '10:20:00' AND TIME(a.data_hora) <= '14:30:00') OR
    (TIME(a.data_hora) >= '18:00:00' AND TIME(a.data_hora) <= '20:00:00') OR
    (TIME(a.data_hora) >= '22:30:00' OR TIME(a.data_hora) <= '02:00:00')
)
";

$where = " WHERE 1=1 ";
$params = [];

// Usuário com unidade fixa na sessão (rh.unidade1 / rh.unidade2): sempre restrito à própria unidade
if (!empty($_SESSION['unidade'])) {
    $where .= " AND a.unidade = :unidade_sessao";
    $params[':unidade_sessao'] = $_SESSION['unidade'];
}

// Usuário que vê as duas unidades (admin/operador1): pode filtrar por U1, U2 ou ver Todas
$filtro_unidade_admin = '';
if (empty($_SESSION['unidade'])) {
    $filtro_unidade_admin = strtoupper(trim($_GET['unidade_view'] ?? ''));
    if (!in_array($filtro_unidade_admin, ['U1', 'U2'], true)) {
        $filtro_unidade_admin = '';
    }
    if ($filtro_unidade_admin !== '') {
        $where .= " AND a.unidade = :unidade_admin_filtro";
        $params[':unidade_admin_filtro'] = $filtro_unidade_admin;
    }
}

if (!empty($search)) {
    $where .= " AND (a.usuario_nome LIKE :q1 OR a.matricula LIKE :q2)";
    $params[':q1'] = "%$search%";
    $params[':q2'] = "%$search%";
}
if (!empty($filtro_depto)) {
    $where .= " AND a.departamento = :dep";
    $params[':dep'] = $filtro_depto;
}
if (!empty($filtro_disp)) {
    $where .= " AND a.dispositivo LIKE :disp";
    $params[':disp'] = "%$filtro_disp%";
}
if (!empty($data_inicio)) {
    $where .= " AND a.data_hora >= :data_inicio";
    $params[':data_inicio'] = str_replace('T', ' ', $data_inicio) . ':00';
}
if (!empty($data_fim)) {
    $where .= " AND a.data_hora <= :data_fim";
    $params[':data_fim'] = str_replace('T', ' ', $data_fim) . ':59';
}
if ($filtro_hora !== null) {
    $where .= " AND HOUR(a.data_hora) = :hora_filtro";
    $params[':hora_filtro'] = $filtro_hora;
}

// A cláusula de saídas é uma cópia da base ANTES de aplicar o filtro de turno/hora
// (uma saída pode ocorrer fora da janela do turno filtrado, ex.: almoço filtrado mas
// a saída batida às 14:45 fica de fora da janela de 10:20-14:30). Também estende o
// fim do período em 4h para capturar saídas tardias próximas ao limite do filtro.
$where_saida = $where;
$params_saida = $params;
if (!empty($data_fim)) {
    $params_saida[':data_fim'] = date('Y-m-d H:i:s', strtotime(str_replace('T', ' ', $data_fim) . ':59 +4 hours'));
}

if (!empty($filtro_refeicoes)) {
    $conds_turnos = [];
    if (in_array('almoco', $filtro_refeicoes)) {
        $conds_turnos[] = "(TIME(a.data_hora) >= '10:20:00' AND TIME(a.data_hora) <= '14:30:00')";
    }
    if (in_array('janta', $filtro_refeicoes)) {
        $conds_turnos[] = "(TIME(a.data_hora) >= '18:00:00' AND TIME(a.data_hora) <= '20:00:00')";
    }
    if (in_array('ceia', $filtro_refeicoes)) {
        $conds_turnos[] = "(TIME(a.data_hora) >= '22:30:00' OR TIME(a.data_hora) <= '02:00:00')";
    }
    if (in_array('fora', $filtro_refeicoes)) {
        $conds_turnos[] = "(NOT $sql_cond_horario_padrao)";
    }
    if (!empty($conds_turnos)) {
        $where .= " AND (" . implode(" OR ", $conds_turnos) . ")";
    }
}
if ($filtro_hora !== null) {
    // O filtro de hora específica também não deve restringir a busca de saídas
    unset($params_saida[':hora_filtro']);
    $where_saida = str_replace(" AND HOUR(a.data_hora) = :hora_filtro", "", $where_saida);
}

if (!empty($_SESSION['unidade'])) {
    $lista_deptos = $pdo->prepare("SELECT DISTINCT departamento FROM acessos_refeitorio WHERE departamento IS NOT NULL AND departamento != '' AND unidade = :u ORDER BY departamento ASC");
    $lista_deptos->execute([':u' => $_SESSION['unidade']]);
    $lista_deptos = $lista_deptos->fetchAll(PDO::FETCH_COLUMN);

    $lista_todos_usuarios = $pdo->prepare("SELECT DISTINCT usuario_nome FROM acessos_refeitorio WHERE unidade = :u ORDER BY usuario_nome ASC");
    $lista_todos_usuarios->execute([':u' => $_SESSION['unidade']]);
    $lista_todos_usuarios = $lista_todos_usuarios->fetchAll(PDO::FETCH_COLUMN);
} elseif ($filtro_unidade_admin !== '') {
    $lista_deptos = $pdo->prepare("SELECT DISTINCT departamento FROM acessos_refeitorio WHERE departamento IS NOT NULL AND departamento != '' AND unidade = :u ORDER BY departamento ASC");
    $lista_deptos->execute([':u' => $filtro_unidade_admin]);
    $lista_deptos = $lista_deptos->fetchAll(PDO::FETCH_COLUMN);

    $lista_todos_usuarios = $pdo->prepare("SELECT DISTINCT usuario_nome FROM acessos_refeitorio WHERE unidade = :u ORDER BY usuario_nome ASC");
    $lista_todos_usuarios->execute([':u' => $filtro_unidade_admin]);
    $lista_todos_usuarios = $lista_todos_usuarios->fetchAll(PDO::FETCH_COLUMN);
} else {
    $lista_deptos = $pdo->query("SELECT DISTINCT departamento FROM acessos_refeitorio WHERE departamento IS NOT NULL AND departamento != '' ORDER BY departamento ASC")->fetchAll(PDO::FETCH_COLUMN);
    $lista_todos_usuarios = $pdo->query("SELECT DISTINCT usuario_nome FROM acessos_refeitorio ORDER BY usuario_nome ASC")->fetchAll(PDO::FETCH_COLUMN);
}

// -----------------------------------------------------------------------------
// 5b. PESSOAS DISTINTAS (PARA A TELA DE MESCLAGEM DE DUPLICADOS) + SUGESTÕES
// AUTOMÁTICAS DE QUEM PROVAVELMENTE É A MESMA PESSOA (nome truncado ou mesma
// matrícula gravada com nomes diferentes).
// -----------------------------------------------------------------------------
$pessoas_distintas = [];
$sugestoes_duplicatas = []; // nome => [nomes sugeridos como a mesma pessoa]

if ($is_admin) {
    $sql_pessoas = "
        SELECT
            a1.usuario_nome,
            (SELECT a2.matricula FROM acessos_refeitorio a2
                WHERE a2.usuario_nome = a1.usuario_nome
                ORDER BY a2.data_hora DESC, a2.id DESC LIMIT 1) AS matricula,
            (SELECT a2.departamento FROM acessos_refeitorio a2
                WHERE a2.usuario_nome = a1.usuario_nome
                ORDER BY a2.data_hora DESC, a2.id DESC LIMIT 1) AS departamento,
            (SELECT a2.unidade FROM acessos_refeitorio a2
                WHERE a2.usuario_nome = a1.usuario_nome
                ORDER BY a2.data_hora DESC, a2.id DESC LIMIT 1) AS unidade,
            COUNT(*) AS qtd_registros
        FROM acessos_refeitorio a1
    ";
    $params_pessoas = [];
    if (!empty($_SESSION['unidade'])) {
        $sql_pessoas .= " WHERE a1.unidade = :u";
        $params_pessoas[':u'] = $_SESSION['unidade'];
    } elseif ($filtro_unidade_admin !== '') {
        $sql_pessoas .= " WHERE a1.unidade = :u";
        $params_pessoas[':u'] = $filtro_unidade_admin;
    }
    $sql_pessoas .= " GROUP BY a1.usuario_nome ORDER BY a1.usuario_nome ASC";

    $stmt_pessoas = $pdo->prepare($sql_pessoas);
    $stmt_pessoas->execute($params_pessoas);
    $pessoas_distintas = $stmt_pessoas->fetchAll(PDO::FETCH_ASSOC);

    // Detecção ingênua de possíveis duplicatas: mesma matrícula não-vazia em
    // nomes diferentes, ou um nome normalizado é prefixo do outro (caso
    // clássico de truncamento do equipamento facial). Não tenta ser esperto
    // demais — é só uma sugestão, quem decide é o admin.
    $total_pessoas = count($pessoas_distintas);
    for ($i = 0; $i < $total_pessoas; $i++) {
        for ($k = $i + 1; $k < $total_pessoas; $k++) {
            // Nunca sugere mesclar gente de filiais diferentes — mesmo nome em
            // Unidade 1 e Unidade 2 é (quase sempre) coincidência entre duas pessoas
            // diferentes, não a mesma pessoa duplicada.
            if (($pessoas_distintas[$i]['unidade'] ?? '') !== ($pessoas_distintas[$k]['unidade'] ?? '')) {
                continue;
            }

            $nomeA = $pessoas_distintas[$i]['usuario_nome'];
            $nomeB = $pessoas_distintas[$k]['usuario_nome'];
            $matA = trim((string)($pessoas_distintas[$i]['matricula'] ?? ''));
            $matB = trim((string)($pessoas_distintas[$k]['matricula'] ?? ''));

            $normA = normalizarNomePessoa($nomeA);
            $normB = normalizarNomePessoa($nomeB);

            $provavelDuplicata = false;
            if ($matA !== '' && $matA === $matB) {
                $provavelDuplicata = true;
            } elseif (strlen($normA) >= 6 && strlen($normB) >= 6) {
                if (strpos($normB, $normA) === 0 || strpos($normA, $normB) === 0) {
                    $provavelDuplicata = true;
                }
            }

            if ($provavelDuplicata) {
                $sugestoes_duplicatas[$nomeA][] = $nomeB;
                $sugestoes_duplicatas[$nomeB][] = $nomeA;
            }
        }
    }
}

// -----------------------------------------------------------------------------
// 6. MAPEAMENTO GLOBAL DE SAÍDAS E PROCESSAMENTO DE ENTRADAS PARA KPIS
// -----------------------------------------------------------------------------
$sql_list_raw = "SELECT a.* FROM acessos_refeitorio a $where ORDER BY a.data_hora ASC";
$stmt_list_raw = $pdo->prepare($sql_list_raw);
$stmt_list_raw->execute($params);
$todos_registros_brutos = $stmt_list_raw->fetchAll(PDO::FETCH_ASSOC);

$todos_registros_limpos = aplicarDebounce30Minutos($todos_registros_brutos);

$entradas_limpas = [];
foreach ($todos_registros_limpos as $reg) {
    if (!isRegistroSaida($reg['ponto_acesso'] ?? '', $reg['dispositivo'] ?? '')) {
        $entradas_limpas[] = $reg;
    }
}

// Busca as saídas separadamente, sem o filtro de turno/hora (uma saída pode
// ocorrer fora da janela do turno filtrado e não pode ficar de fora do cruzamento)
$sql_saidas_raw = "SELECT a.* FROM acessos_refeitorio a $where_saida ORDER BY a.data_hora ASC";
$stmt_saidas_raw = $pdo->prepare($sql_saidas_raw);
$stmt_saidas_raw->execute($params_saida);
$todos_saidas_brutas = $stmt_saidas_raw->fetchAll(PDO::FETCH_ASSOC);
$todos_saidas_limpas = aplicarDebounce30Minutos($todos_saidas_brutas);

$saidas_map_usr = [];
$entradas_map_usr = [];
foreach ($todos_saidas_limpas as $reg) {
    if (isRegistroSaida($reg['ponto_acesso'] ?? '', $reg['dispositivo'] ?? '')) {
        $saidas_map_usr[$reg['usuario_nome']][] = strtotime($reg['data_hora']);
    } else {
        // $todos_saidas_limpas vem de uma busca sem filtro de turno (ver
        // $where_saida acima), então também serve pra saber quando a pessoa
        // bateu uma NOVA entrada (reentrada) — usado em obterHorarioSaida().
        $entradas_map_usr[$reg['usuario_nome']][] = strtotime($reg['data_hora']);
    }
}

$registros_no_horario = [];
$registros_fora_horario = [];
$registros_reentradas = [];
$usuarios_no_horario = [];

$dias_com_refeicoes = [];
$ultimo_acesso_usuario_janela = [];

$total_almoco = 0;
$total_janta = 0;
$total_ceia = 0;
$total_cartoes_geral = 0;

$resumo_por_dia = [];

// A detecção de reentrada compara cada acesso com o acesso ANTERIOR do mesmo
// usuário/janela — por isso precisa processar em ordem CRESCENTE de horário.
// $entradas_limpas vem em ordem decrescente (mais recente primeiro, usada
// para exibição), então usamos uma cópia ordenada apenas para esta análise;
// os arrays de resultado são reordenados de volta (mais recente primeiro)
// ao final, sem afetar a ordem de exibição/paginação.
$entradas_para_analise = $entradas_limpas;
usort($entradas_para_analise, fn($a, $b) => strtotime($a['data_hora']) <=> strtotime($b['data_hora']));

foreach ($entradas_para_analise as $reg) {
    $u_nome = $reg['usuario_nome'];
    $e_corp = isCartaoCorporativo($u_nome);
    $no_horario = isNoHorarioValido($reg, $isentos_horario);

    // "Dia" de refeitório: das 10:20 de hoje até as 03:00 do dia seguinte
    $d_dia = getDiaReferencia($reg['data_hora']);

    if (!isset($resumo_por_dia[$d_dia])) {
        $resumo_por_dia[$d_dia] = [
            'data' => $d_dia,
            'almoco' => 0, 'almoco_cartao' => 0,
            'janta' => 0, 'janta_cartao' => 0,
            'ceia' => 0, 'ceia_cartao' => 0,
            'fora_horario' => 0, 'fora_horario_cartao' => 0,
            'no_horario' => 0, 'no_horario_cartao' => 0,
            'reentradas' => 0,
            'cartao_total_dia' => 0,
            'usuarios' => []
        ];
    }

    if ($e_corp) {
        $total_cartoes_geral++;
        $resumo_por_dia[$d_dia]['cartao_total_dia']++;
    }

    if ($no_horario) {
        $janela_info = getTurnoRefeicao($reg['data_hora']);
        $janela = $janela_info['janela'];

        // Regra da janta: precisa ficar pelo menos 5 minutos entre entrada e
        // saída pra contar como refeição de verdade (menos que isso, só
        // passou, não jantou). Isso NÃO é "Fora de Horário" — a batida
        // aconteceu dentro do horário certo, só não durou o suficiente pra
        // ser uma refeição — então simplesmente não entra em nenhuma aba,
        // não conta refeição e não conta "Fora de Horário" também. Quando
        // não há saída batida, dá o benefício da dúvida e conta normalmente
        // — não dá pra provar que ficou pouco tempo.
        if ($janela === 'janta' && !$e_corp) {
            $ts_entrada_janta = strtotime($reg['data_hora']);
            $hora_saida_janta = obterHorarioSaida($u_nome, $ts_entrada_janta, $saidas_map_usr);
            if ($hora_saida_janta !== '--') {
                $ts_saida_janta = strtotime(date('Y-m-d', $ts_entrada_janta) . ' ' . $hora_saida_janta);
                if ($ts_saida_janta < $ts_entrada_janta) $ts_saida_janta += 86400; // saída passou da meia-noite
                if (($ts_saida_janta - $ts_entrada_janta) < 300) {
                    continue;
                }
            }
        }

        // Agrupa acessos "Fora de Horário" (liberados por isenção de horário,
        // sem janela de refeição definida) em um balde próprio, para que
        // reentradas também sejam detectadas nesse caso.
        $janela_chave = $janela ?? '__fora_horario__';

        // Verifica se é reentrada ANTES de contabilizar como refeição válida:
        // uma 2ª batida na mesma janela (30min a 6h depois da 1ª) é reentrada
        // e NÃO deve contar como almoço/janta/ceia, nem aparecer na aba
        // "No Horário" — apenas a primeira batida da janela é válida.
        //
        // Isenção de reentrada: a pessoa isenta não é jogada na aba de
        // auditoria "Reentradas" (não é tratada como suspeita), mas ela
        // TAMBÉM não pode contabilizar a mesma refeição duas vezes — a
        // isenção não é uma isenção de contagem, é só uma isenção de ficar
        // marcada/auditada como reentrada.
        $e_reentrada = false;
        $diff_reentrada = null;
        $e_isento_reentrada = in_array($u_nome, $isentos_reentrada);
        if (!$e_corp) {
            $ts_atual = strtotime($reg['data_hora']);
            if (isset($ultimo_acesso_usuario_janela[$u_nome][$janela_chave])) {
                $ts_ant = $ultimo_acesso_usuario_janela[$u_nome][$janela_chave];
                $diff = $ts_atual - $ts_ant;
                if ($diff >= 1200 && $diff < 21600) { // 20 minutos a 6 horas
                    $e_reentrada = true;
                    $diff_reentrada = $diff;
                }
            }
            $ultimo_acesso_usuario_janela[$u_nome][$janela_chave] = $ts_atual;
        }

        // Mesma regra da janta, aplicada à reentrada: precisa ficar pelo menos
        // 3 minutos entre a batida de reentrada e a saída pra contar de
        // verdade (menos que isso, só passou — não entra em nenhuma aba,
        // igual à janta curta). Sem saída batida, benefício da dúvida.
        if ($e_reentrada && !$e_corp) {
            $ts_reentrada = strtotime($reg['data_hora']);
            $hora_saida_reentrada = obterHorarioSaida($u_nome, $ts_reentrada, $saidas_map_usr);
            if ($hora_saida_reentrada !== '--') {
                $ts_saida_reentrada = strtotime(date('Y-m-d', $ts_reentrada) . ' ' . $hora_saida_reentrada);
                if ($ts_saida_reentrada < $ts_reentrada) $ts_saida_reentrada += 86400;
                if (($ts_saida_reentrada - $ts_reentrada) < 180) {
                    continue;
                }
            }
        }

        if ($e_reentrada && $e_isento_reentrada) {
            // Isento: batida repetida na mesma janela é apenas ignorada —
            // não conta refeição de novo e não entra na aba de auditoria.
        } elseif ($e_reentrada) {
            // Guarda a diferença calculada AQUI (única fonte de verdade) pra
            // exibição usar depois — evita ter uma segunda lógica de reentrada
            // recalculando por conta própria na tela (que divergia desta em
            // casos que cruzam a meia-noite, ex.: ceia).
            $reg['_diff_reentrada_segundos'] = $diff_reentrada;
            $registros_reentradas[] = $reg;
            $resumo_por_dia[$d_dia]['reentradas']++;
        } else {
            $registros_no_horario[] = $reg;
            $usuarios_no_horario[$u_nome] = true;

            $dias_com_refeicoes[$d_dia] = true;
            $resumo_por_dia[$d_dia]['no_horario']++;
            if ($e_corp) $resumo_por_dia[$d_dia]['no_horario_cartao']++;

            $resumo_por_dia[$d_dia]['usuarios'][$u_nome] = true;

            if ($janela === 'almoco') {
                $total_almoco++;
                $resumo_por_dia[$d_dia]['almoco']++;
                if ($e_corp) $resumo_por_dia[$d_dia]['almoco_cartao']++;
            } elseif ($janela === 'janta') {
                $total_janta++;
                $resumo_por_dia[$d_dia]['janta']++;
                if ($e_corp) $resumo_por_dia[$d_dia]['janta_cartao']++;
            } elseif ($janela === 'ceia') {
                $total_ceia++;
                $resumo_por_dia[$d_dia]['ceia']++;
                if ($e_corp) $resumo_por_dia[$d_dia]['ceia_cartao']++;
            }
        }
    } else {
        $registros_fora_horario[] = $reg;
        $resumo_por_dia[$d_dia]['fora_horario']++;
        if ($e_corp) $resumo_por_dia[$d_dia]['fora_horario_cartao']++;
    }
}

// Restaura a ordem de exibição (mais recente primeiro) nos três resultados,
// já que a análise acima precisou processá-los em ordem crescente.
usort($registros_no_horario, fn($a, $b) => strtotime($b['data_hora']) <=> strtotime($a['data_hora']));
usort($registros_fora_horario, fn($a, $b) => strtotime($b['data_hora']) <=> strtotime($a['data_hora']));
usort($registros_reentradas, fn($a, $b) => strtotime($b['data_hora']) <=> strtotime($a['data_hora']));

ksort($resumo_por_dia); // ordem crescente — usada como está no relatório PDF (leitura cronológica)

// Cópia em ordem decrescente (dia mais novo primeiro) só pra tela — no PDF
// a ordem cronológica de leitura (mais antigo primeiro) continua fazendo
// mais sentido, então $resumo_por_dia original não muda.
$resumo_por_dia_tela = array_reverse($resumo_por_dia, true);

$total_no_horario = count($registros_no_horario);
$total_fora_horario = count($registros_fora_horario);
$total_usuarios_filtrado = count($usuarios_no_horario);
$total_reentradas = count($registros_reentradas);

// -----------------------------------------------------------------------------
// MÉDIAS: (Almoço + Janta + Ceia) por dia de refeitório, geral / dias úteis / fim de semana
// O dia da semana usado é o do dia de referência (início às 10:20)
// -----------------------------------------------------------------------------
$total_almoco_janta = $total_almoco + $total_janta; // mantido para compatibilidade de exibição antiga
$total_refeicoes_geral = $total_almoco + $total_janta + $total_ceia;
$qtd_dias_com_refeicao = count($dias_com_refeicoes);
$media_refeicoes_dia = $qtd_dias_com_refeicao > 0 ? ($total_refeicoes_geral / $qtd_dias_com_refeicao) : 0;

// Quando o filtro aplicado cobre apenas 1 dia de refeitório (ou nenhum), as
// "médias" (por dia / dias úteis / fim de semana) não fazem sentido — nesse
// caso o painel exibe os totais por refeição (Almoço/Janta/Ceia) daquele dia.
$eh_periodo_dia_unico = ($qtd_dias_com_refeicao <= 1);

$soma_semana = 0; $dias_semana_qtd = 0;
$soma_fds = 0; $dias_fds_qtd = 0;

foreach ($resumo_por_dia as $d_str => $r_dia) {
    if (empty($r_dia['usuarios']) && $r_dia['almoco'] === 0 && $r_dia['janta'] === 0 && $r_dia['ceia'] === 0) continue;
    $tot_refeicoes_dia = $r_dia['almoco'] + $r_dia['janta'] + $r_dia['ceia'];
    $dia_semana_n = (int)date('N', strtotime($d_str)); // 1 (segunda) .. 7 (domingo)
    if ($dia_semana_n >= 1 && $dia_semana_n <= 5) {
        $soma_semana += $tot_refeicoes_dia;
        $dias_semana_qtd++;
    } else {
        $soma_fds += $tot_refeicoes_dia;
        $dias_fds_qtd++;
    }
}

$media_seg_sex = $dias_semana_qtd > 0 ? ($soma_semana / $dias_semana_qtd) : 0;
$media_sab_dom = $dias_fds_qtd > 0 ? ($soma_fds / $dias_fds_qtd) : 0;

// -----------------------------------------------------------------------------
// 6.1 EXPORTAÇÃO CSV (dados filtrados, prontos para Excel/planilhas)
// -----------------------------------------------------------------------------
if (isset($_GET['export']) && $_GET['export'] === 'csv') {
    registrarAuditoria($pdo, $_SESSION['user_id'], 'Exportação CSV', "Registros: " . count($entradas_limpas));

    header('Content-Type: text/csv; charset=UTF-8');
    header('Content-Disposition: attachment; filename="refeitorio_' . date('Y-m-d_His') . '.csv"');

    $saida = fopen('php://output', 'w');
    fprintf($saida, chr(0xEF).chr(0xBB).chr(0xBF)); // BOM
    fputcsv($saida, ['Nome', 'Matrícula', 'Departamento', 'Credencial', 'Data', 'Hora Entrada', 'Hora Saída', 'Turno', 'Dispositivo', 'Ponto de Acesso'], ';');

    foreach ($entradas_limpas as $reg) {
        $turno_info = getTurnoRefeicao($reg['data_hora']);
        $ts_ent = strtotime($reg['data_hora']);
        $hora_saida = obterHorarioSaida($reg['usuario_nome'], $ts_ent, $saidas_map_usr);
        fputcsv($saida, [
            $reg['usuario_nome'],
            $reg['matricula'] ?? '-',
            $reg['departamento'] ?? 'Não Informado',
            $reg['credencial_tipo'] ?? 'Facial',
            date('d/m/Y', $ts_ent),
            date('H:i:s', $ts_ent),
            $hora_saida,
            $turno_info['nome'],
            $reg['dispositivo'],
            $reg['ponto_acesso'] ?? '-',
        ], ';');
    }
    fclose($saida);
    exit;
}

// -----------------------------------------------------------------------------
// 7. RELATÓRIO EXECUTIVO EM PDF
// -----------------------------------------------------------------------------
if (isset($_GET['export']) && $_GET['export'] === 'pdf') {
    // Versão reduzida: só a tabela dia-a-dia (Almoço/Janta/Ceia por dia),
    // sem a lista detalhada de cada funcionário — pedida pro botão
    // "Relatório Rápido do Dia" e pro checkbox "Só resumo diário".
    $resumo_diario_apenas = isset($_GET['resumo_diario']) && $_GET['resumo_diario'] === '1';

    // "completo" = header da pessoa + tabela com cada batida (padrão histórico).
    // "rapido" = só o header da pessoa (nome, matrícula, departamento e os
    // badges de Almoço/Janta/Ceia/Total), sem a lista de batidas individuais.
    // O resumo diário sempre usa o formato rápido pra lista de pessoas.
    $modo_relatorio = ($_GET['modo'] ?? 'completo') === 'rapido' ? 'rapido' : 'completo';
    $mostrar_detalhe_por_pessoa = ($modo_relatorio !== 'rapido') && !$resumo_diario_apenas;

    registrarAuditoria($pdo, $_SESSION['user_id'], 'Exportação PDF' . ($resumo_diario_apenas ? ' (resumo diário)' : '') . ' - modo: ' . $modo_relatorio, "Registros: " . count($entradas_limpas));

    // Considera apenas a PRIMEIRA entrada de cada pessoa em cada REFEIÇÃO do dia
    // (almoço, janta e ceia contam separadamente); só descarta batida repetida
    // dentro da MESMA refeição (ex.: passou duas vezes na catraca do almoço).
    // Importante: a chave inclui a janela (almoço/janta/ceia), não só o dia —
    // do contrário, quem bate almoço E janta no mesmo dia perderia a janta.
    $rows_ordenadas = $entradas_limpas;
    usort($rows_ordenadas, fn($a, $b) => strtotime($a['data_hora']) <=> strtotime($b['data_hora']));

    $primeira_do_dia = []; // chave: usuario|dia_referencia|janela
    $rows_export = [];
    foreach ($rows_ordenadas as $rx) {
        $janela_rx = getTurnoRefeicao($rx['data_hora'])['janela'] ?? 'fora';
        $chave = $rx['usuario_nome'] . '|' . getDiaReferencia($rx['data_hora']) . '|' . $janela_rx;
        if (isset($primeira_do_dia[$chave])) continue;
        $primeira_do_dia[$chave] = true;
        $rows_export[] = $rx;
    }

    // A matrícula nem sempre vem preenchida em toda batida da mesma pessoa
    // (ex.: o equipamento não resolveu o cadastro naquele acesso específico).
    // Como chaveAgrupamentoPessoa() usa MAT_xxx quando há matrícula e
    // NOME_xxx quando não há, calcular a chave por linha faz a MESMA pessoa
    // cair em dois grupos diferentes conforme a batida tinha ou não
    // matrícula — daí o "Total" de cada grupo sair pequeno demais. Aqui a
    // matrícula/departamento são consolidados por nome ANTES de agrupar,
    // pra toda batida da mesma pessoa usar sempre a mesma chave.
    $matricula_por_nome = [];
    $departamento_por_nome = [];
    foreach ($rows_export as $rx) {
        $nome_rx = $rx['usuario_nome'];
        $mat_rx = trim((string)($rx['matricula'] ?? ''));
        $dep_rx = trim((string)($rx['departamento'] ?? ''));
        if ($mat_rx !== '' && $mat_rx !== '-' && empty($matricula_por_nome[$nome_rx])) {
            $matricula_por_nome[$nome_rx] = $mat_rx;
        }
        if ($dep_rx !== '' && $dep_rx !== 'Não Informado' && empty($departamento_por_nome[$nome_rx])) {
            $departamento_por_nome[$nome_rx] = $dep_rx;
        }
    }

    $emp_grouped = [];
    foreach ($rows_export as $rx) {
        $t_info = getTurnoRefeicao($rx['data_hora']);
        $j = $t_info['janela'];

        // Este relatório só deve listar batidas dentro de uma janela de
        // refeição válida (almoço a partir das 10:20, janta ou ceia) —
        // "Fora de Horário" fica de fora daqui.
        if ($j === null) continue;

        $nome_rx = $rx['usuario_nome'];
        $rx_consolidado = $rx;
        $rx_consolidado['matricula'] = $matricula_por_nome[$nome_rx] ?? $rx['matricula'] ?? '';

        $chave = chaveAgrupamentoPessoa($rx_consolidado);
        if (!isset($emp_grouped[$chave])) {
            $emp_grouped[$chave] = [
                'nome' => $nome_rx,
                'matricula' => $matricula_por_nome[$nome_rx] ?? ($rx['matricula'] ?? '-'),
                'departamento' => $departamento_por_nome[$nome_rx] ?? ($rx['departamento'] ?? 'Não Informado'),
                'is_corp' => isCartaoCorporativo($nome_rx),
                'registros' => [],
                'kpis' => ['almoco' => 0, 'janta' => 0, 'ceia' => 0, 'fora' => 0]
            ];
        }
        $emp_grouped[$chave]['registros'][] = $rx;

        if ($j === 'almoco') $emp_grouped[$chave]['kpis']['almoco']++;
        elseif ($j === 'janta') $emp_grouped[$chave]['kpis']['janta']++;
        elseif ($j === 'ceia') $emp_grouped[$chave]['kpis']['ceia']++;
    }

    // Ordena pelo NOME de exibição (não pela chave interna MAT_/NOME_, que
    // misturaria a ordem — todo "MAT_" vem antes de todo "NOME_" no ksort).
    uasort($emp_grouped, fn($a, $b) => strnatcasecmp($a['nome'], $b['nome']));

    $nomes_turnos = [];
    if (empty($filtro_refeicoes)) {
        $nomes_turnos[] = "Todos os Turnos";
    } else {
        if (in_array('almoco', $filtro_refeicoes)) $nomes_turnos[] = "Almoço";
        if (in_array('janta', $filtro_refeicoes)) $nomes_turnos[] = "Janta";
        if (in_array('ceia', $filtro_refeicoes)) $nomes_turnos[] = "Ceia";
        if (in_array('fora', $filtro_refeicoes)) $nomes_turnos[] = "Fora do Horário";
    }
    $texto_turnos = implode(', ', $nomes_turnos);
    ?>
    <!DOCTYPE html>
    <html lang="pt-br">
    <head>
        <meta charset="UTF-8">
        <title>Relatorio_Executivo_Refeitorio_<?= date('Y-m-d') ?></title>
        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
        <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css" rel="stylesheet">
        <style>
            body { background-color: #ffffff; color: #0f172a; font-family: 'Segoe UI', Arial, sans-serif; padding: 20px; }
            .pdf-header { border-bottom: 2px solid #0f172a; padding-bottom: 10px; margin-bottom: 15px; }
            .card-kpi { border: 1px solid #cbd5e1; background: #f8fafc; border-radius: 8px; padding: 10px; text-align: center; }
            .kpi-title { font-size: 0.68rem; font-weight: 700; color: #64748b; text-transform: uppercase; }
            .kpi-value { font-size: 1.25rem; font-weight: 800; color: #0f172a; margin-top: 2px; }
            
            .emp-block { page-break-inside: avoid; border: 1px solid #cbd5e1; border-radius: 8px; margin-bottom: 15px; padding: 12px; background: #fafafa; }
            .emp-header { border-bottom: 1px solid #e2e8f0; padding-bottom: 8px; margin-bottom: 10px; }
            
            .table-pdf { font-size: 0.76rem; margin-bottom: 0; }
            .table-pdf th { background-color: #0f172a !important; color: #ffffff !important; font-size: 0.68rem; text-transform: uppercase; font-weight: 700; border: none; }
            .table-pdf td { border-bottom: 1px solid #e2e8f0; padding: 5px 8px; vertical-align: middle; }
            
            .card-subtext { font-size: 0.65rem; color: #d97706; font-weight: 600; display: block; margin-top: 2px; }

            @media print {
                .no-print { display: none !important; }
                body { padding: 0; }
                @page { margin: 1cm; size: A4 landscape; }
                .emp-block { page-break-inside: avoid; }
            }
        </style>
    </head>
    <body>
        <div class="no-print d-flex justify-content-between align-items-center mb-4 p-3 bg-light rounded border border-secondary-subtle shadow-sm">
            <div>
                <h6 class="fw-bold m-0 text-dark"><i class="fa-solid fa-file-pdf text-danger me-2 fs-5"></i>Pré-visualização do Relatório em PDF</h6>
                <small class="text-muted">Clique no botão ao lado para salvar em PDF ou imprimir diretamente.</small>
            </div>
            <div class="d-flex gap-2">
                <button onclick="window.print()" class="btn btn-danger btn-sm fw-bold px-3"><i class="fa-solid fa-print me-1"></i> Imprimir / Salvar em PDF</button>
                <button onclick="window.close()" class="btn btn-outline-secondary btn-sm px-3"><i class="fa-solid fa-xmark me-1"></i> Fechar</button>
            </div>
        </div>

        <div class="pdf-header d-flex justify-content-between align-items-end">
            <div>
                <h3 class="fw-bold text-dark m-0"><i class="fa-solid fa-sliders me-2 text-primary"></i>SISTEMA DE CONTROLE DE ACESSO</h3>
                <h5 class="text-secondary fw-semibold m-0 mt-1">
                    Relatório <?= $resumo_diario_apenas ? 'Resumo Diário' : 'Executivo' ?> de Refeições
                </h5>
            </div>
            <div class="text-end small text-muted">
                <div><strong>Emissão:</strong> <?= date('d/m/Y H:i:s') ?></div>
                <div><strong>Emitido por:</strong> <?= htmlspecialchars($_SESSION['user_name']) ?></div>
            </div>
        </div>

        <div class="mb-3 p-2 bg-light rounded border border-subtle small d-flex justify-content-between">
            <span><strong>Filtro Temporal:</strong> <?= !empty($data_inicio) ? date('d/m/Y H:i', strtotime($data_inicio)) : 'Início do Banco' ?> até <?= !empty($data_fim) ? date('d/m/Y H:i', strtotime($data_fim)) : 'Hoje' ?></span>
            <span><strong>Departamento:</strong> <?= !empty($filtro_depto) ? htmlspecialchars($filtro_depto) : 'Todos' ?></span>
            <span><strong>Turnos Filtrados:</strong> <?= htmlspecialchars($texto_turnos) ?></span>
        </div>

        <!-- TOP KPIS GERAIS NA IMPRESSÃO -->
        <div class="row g-2 mb-4">
            <div class="col">
                <div class="card-kpi">
                    <div class="kpi-title">Refeições No Horário</div>
                    <div class="kpi-value text-primary"><?= number_format($total_no_horario, 0, ',', '.') ?></div>
                </div>
            </div>
            <div class="col">
                <div class="card-kpi">
                    <div class="kpi-title">Fora do Horário</div>
                    <div class="kpi-value text-warning"><?= number_format($total_fora_horario, 0, ',', '.') ?></div>
                </div>
            </div>
            <div class="col">
                <div class="card-kpi">
                    <div class="kpi-title">Pessoas Únicas</div>
                    <div class="kpi-value text-success"><?= count($emp_grouped) ?></div>
                </div>
            </div>
            <div class="col">
                <div class="card-kpi">
                    <div class="kpi-title">Uso de Cartões (Refeitório)</div>
                    <div class="kpi-value text-amber" style="color: #d97706;"><?= number_format($total_cartoes_geral, 0, ',', '.') ?></div>
                </div>
            </div>
            <div class="col">
                <div class="card-kpi">
                    <div class="kpi-title">Almoço</div>
                    <div class="kpi-value" style="color: #8b5cf6;"><?= number_format($total_almoco, 0, ',', '.') ?></div>
                </div>
            </div>
            <div class="col">
                <div class="card-kpi">
                    <div class="kpi-title">Janta</div>
                    <div class="kpi-value" style="color: #3b82f6;"><?= number_format($total_janta, 0, ',', '.') ?></div>
                </div>
            </div>
            <div class="col">
                <div class="card-kpi">
                    <div class="kpi-title">Ceia</div>
                    <div class="kpi-value" style="color: #ec4899;"><?= number_format($total_ceia, 0, ',', '.') ?></div>
                </div>
            </div>
        </div>

        <h6 class="fw-bold text-dark mb-2"><i class="fa-solid fa-calendar-days me-1 text-primary"></i>Resumo Isolado Dia a Dia (Detalhamento Geral)</h6>
        <table class="table table-pdf table-bordered align-middle mb-4 text-center">
            <thead>
                <tr>
                    <th class="text-start">Data</th>
                    <th>☀️ Almoço</th>
                    <th>🍲 Janta</th>
                    <th>🌙 Ceia</th>
                    <th>⚠️ Fora Horário</th>
                    <th>💳 Cartões do Dia</th>
                    <th>👥 Pessoas Únicas</th>
                    <th>Total do Dia</th>
                </tr>
            </thead>
            <tbody>
                <?php if (!empty($resumo_por_dia)): ?>
                    <?php foreach($resumo_por_dia as $d_str => $r_dia): 
                        $tot_d = $r_dia['no_horario'] + $r_dia['fora_horario'];
                    ?>
                    <tr>
                        <td class="text-start fw-bold text-dark"><?= date('d/m/Y', strtotime($d_str)) ?></td>
                        <td>
                            <strong class="text-primary"><?= $r_dia['almoco'] ?></strong>
                            <?php if ($r_dia['almoco_cartao'] > 0): ?>
                                <span class="card-subtext">(<?= $r_dia['almoco_cartao'] ?> 💳)</span>
                            <?php endif; ?>
                        </td>
                        <td>
                            <strong class="text-dark"><?= $r_dia['janta'] ?></strong>
                            <?php if ($r_dia['janta_cartao'] > 0): ?>
                                <span class="card-subtext">(<?= $r_dia['janta_cartao'] ?> 💳)</span>
                            <?php endif; ?>
                        </td>
                        <td>
                            <strong style="color: #8b5cf6;"><?= $r_dia['ceia'] ?></strong>
                            <?php if ($r_dia['ceia_cartao'] > 0): ?>
                                <span class="card-subtext">(<?= $r_dia['ceia_cartao'] ?> 💳)</span>
                            <?php endif; ?>
                        </td>
                        <td><strong class="text-warning"><?= $r_dia['fora_horario'] ?></strong></td>
                        <td class="fw-bold" style="color: #d97706;"><?= $r_dia['cartao_total_dia'] ?></td>
                        <td class="fw-semibold text-success"><?= count($r_dia['usuarios']) ?></td>
                        <td class="fw-bold text-dark"><?= $tot_d ?></td>
                    </tr>
                    <?php endforeach; ?>
                <?php else: ?>
                    <tr><td colspan="8" class="text-center text-muted py-2">Nenhum dado diário encontrado.</td></tr>
                <?php endif; ?>
            </tbody>
        </table>

        <h6 class="fw-bold text-dark mb-3"><i class="fa-solid fa-users me-1 text-primary"></i><?= $mostrar_detalhe_por_pessoa ? 'Histórico Consolidado por Funcionário (A a Z)' : 'Resumo por Funcionário (A a Z)' ?></h6>

        <?php if (!empty($emp_grouped)): ?>
            <?php $count_emp = 1; ?>
            <?php foreach ($emp_grouped as $chave_grupo => $empData): ?>
                <div class="emp-block">
                    <div class="emp-header d-flex justify-content-between align-items-center">
                        <div>
                            <span class="fw-bold text-dark fs-6"><?= $count_emp++ ?>. <?= htmlspecialchars($empData['nome']) ?></span>
                            <?php if ($empData['is_corp']): ?>
                                <span class="badge bg-warning text-dark ms-1">Cartão Refeitório / Corporativo</span>
                            <?php endif; ?>
                            <div class="small text-muted">
                                Matrícula: <strong><?= htmlspecialchars($empData['matricula']) ?></strong> •
                                Departamento: <strong><?= htmlspecialchars($empData['departamento']) ?></strong>
                            </div>
                        </div>
                        <div class="d-flex gap-1">
                            <span class="badge bg-primary">Almoço: <?= $empData['kpis']['almoco'] ?></span>
                            <span class="badge bg-warning text-dark">Janta: <?= $empData['kpis']['janta'] ?></span>
                            <span class="badge" style="background:#8b5cf6; color:#fff;">Ceia: <?= $empData['kpis']['ceia'] ?></span>
                            <span class="badge bg-dark">Total: <?= count($empData['registros']) ?></span>
                        </div>
                    </div>

                    <?php if ($mostrar_detalhe_por_pessoa): ?>
                    <table class="table table-pdf table-striped align-middle">
                        <thead>
                            <tr>
                                <th style="width: 35px;">#</th>
                                <th>Data do Acesso</th>
                                <th>Horário de Entrada</th>
                                <th>Horário de Saída</th>
                                <th>Turno / Refeição</th>
                                <th>Credencial</th>
                                <th class="text-end">Dispositivo / Ponto</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php
                            $item_num = 1;
                            usort($empData['registros'], fn($a, $b) => strtotime($a['data_hora']) <=> strtotime($b['data_hora']));
                            foreach ($empData['registros'] as $r_emp):
                                $turno_emp = getTurnoRefeicao($r_emp['data_hora']);
                                $ts_ent_emp = strtotime($r_emp['data_hora']);
                                $horario_saida_fmt = obterHorarioSaida($r_emp['usuario_nome'], $ts_ent_emp, $saidas_map_usr);
                            ?>
                            <tr>
                                <td class="fw-bold text-secondary"><?= $item_num++ ?>º</td>
                                <td class="fw-semibold text-dark"><?= date('d/m/Y', strtotime($r_emp['data_hora'])) ?></td>
                                <td class="fw-bold text-primary"><?= date('H:i:s', strtotime($r_emp['data_hora'])) ?></td>
                                <td class="fw-bold text-danger"><?= $horario_saida_fmt ?></td>
                                <td><span class="badge bg-secondary"><?= $turno_emp['nome'] ?></span></td>
                                <td><?= htmlspecialchars($r_emp['credencial_tipo'] ?? 'Facial') ?></td>
                                <td class="text-end text-muted small"><?= htmlspecialchars($r_emp['dispositivo']) ?></td>
                            </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                    <?php endif; ?>
                </div>
            <?php endforeach; ?>
        <?php else: ?>
            <div class="text-center py-4 text-muted">Nenhum registro encontrado para este período.</div>
        <?php endif; ?>

        <div class="mt-4 pt-3 border-top d-flex justify-content-between text-muted small">
            <span>Gestão de Controle de Acesso e Refeitório • Documento Interno</span>
            <span>Relatório Emitido em <?= date('d/m/Y H:i') ?></span>
        </div>

        <script>
            window.onload = function() {
                setTimeout(function() { window.print(); }, 500);
            };
        </script>
    </body>
    </html>
    <?php
    exit;
}

// -----------------------------------------------------------------------------
// 8. DADOS PARA GRÁFICOS
// -----------------------------------------------------------------------------
$picos_raw = array_fill(0, 24, 0);
$deptos_count = [];

foreach ($registros_no_horario as $reg) {
    $h = (int)date('H', strtotime($reg['data_hora']));
    $picos_raw[$h]++;

    $d = $reg['departamento'] ?? 'Outros';
    $deptos_count[$d] = ($deptos_count[$d] ?? 0) + 1;
}

$picos_chart_24h = [];
for ($h = 0; $h < 24; $h++) {
    $picos_chart_24h[] = [
        'hora' => sprintf("%02dh", $h),
        'hora_int' => $h,
        'qtd' => $picos_raw[$h]
    ];
}

arsort($deptos_count);
$deptos_chart = [];
$c = 0;
foreach ($deptos_count as $dep => $qtd) {
    $deptos_chart[] = ['departamento' => $dep, 'qtd' => $qtd];
    if (++$c >= 6) break;
}

// -----------------------------------------------------------------------------
// 9. SELEÇÃO DA ABA ATIVA E PAGINAÇÃO
// -----------------------------------------------------------------------------
if ($aba_atual === 'fora_horario') {
    $registros_limpos = $registros_fora_horario;
} elseif ($aba_atual === 'reentradas') {
    $registros_limpos = $registros_reentradas;
} else {
    $registros_limpos = $registros_no_horario;
}

$total_exibicao_aba = count($registros_limpos);

$limit_param = $_GET['limit'] ?? '50';
$page = max(1, (int)($_GET['page'] ?? 1));

if ($limit_param === 'all') {
    $limit = max(1, $total_exibicao_aba);
    $total_pages = 1;
    $page = 1;
    $offset = 0;
} else {
    $limit = in_array((int)$limit_param, [25, 50, 100, 250, 500]) ? (int)$limit_param : 50;
    $total_pages = max(1, ceil($total_exibicao_aba / $limit));
    if ($page > $total_pages) $page = $total_pages;
    $offset = ($page - 1) * $limit;
}

$registros = array_slice($registros_limpos, $offset, $limit);

$inicio_exibicao = $total_exibicao_aba > 0 ? $offset + 1 : 0;
$fim_exibicao = min($offset + count($registros), $total_exibicao_aba);

$usuarios_pagina = array_unique(array_column($registros, 'usuario_nome'));
$historico_usuarios_dia = [];

if (!empty($usuarios_pagina)) {
    $inQuery = implode(',', array_fill(0, count($usuarios_pagina), '?'));
    $stmt_hist = $pdo->prepare("
        SELECT id, usuario_nome, matricula, departamento, credencial_tipo, dispositivo, ponto_acesso, data_hora, status_evento
        FROM acessos_refeitorio 
        WHERE usuario_nome IN ($inQuery) 
        ORDER BY usuario_nome ASC, data_hora ASC
    ");
    $stmt_hist->execute(array_values($usuarios_pagina));
    $raw_hist = $stmt_hist->fetchAll(PDO::FETCH_ASSOC);

    $raw_hist_limpo = aplicarDebounce30Minutos($raw_hist);

    foreach ($raw_hist_limpo as $h) {
        $data_dia = date('Y-m-d', strtotime($h['data_hora']));
        $historico_usuarios_dia[$h['usuario_nome']][$data_dia][] = $h;
    }
}
?>

<!DOCTYPE html>
<html lang="pt-br">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>GESTÃO DE CONTROLE - Painel Dark</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css" rel="stylesheet">
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        :root {
            --bg-dark: #0b0f19;
            --card-dark: #111827;
            --card-border: #1f293d;
            --text-primary: #f8fafc;
            --text-secondary: #94a3b8;
            --accent-blue: #3b82f6;
            --accent-green: #10b981;
            --accent-amber: #f59e0b;
            --accent-pink: #ec4899;
            --accent-purple: #8b5cf6;
        }

        body { background-color: var(--bg-dark); color: var(--text-primary); font-family: 'Segoe UI', system-ui, sans-serif; }
        .navbar-dark-custom { background-color: #0d1322; border-bottom: 1px solid var(--card-border); }
        .card-dark { background-color: var(--card-dark); border: 1px solid var(--card-border); border-radius: 14px; }
        
        .card-interactive { transition: all 0.25s ease; cursor: pointer; text-decoration: none !important; display: block; }
        .card-interactive:hover { transform: translateY(-3px); }
        
        .avatar-initial-dark {
            width: 38px; height: 38px; border-radius: 50%;
            background: rgba(59, 130, 246, 0.15); color: var(--accent-blue);
            border: 1px solid rgba(59, 130, 246, 0.3); font-weight: 700;
            display: flex; align-items: center; justify-content: center; font-size: 0.85rem;
        }

        .form-control-dark, .form-select-dark { background-color: #1e293b; border: 1px solid #334155; color: #f8fafc; border-radius: 8px; }
        .form-control-dark:focus, .form-select-dark:focus { background-color: #1e293b; border-color: var(--accent-blue); color: #ffffff; }

        .table-dark-custom { --bs-table-bg: transparent; color: var(--text-primary); }
        .table-dark-custom th { background-color: #162032; color: var(--text-secondary); font-weight: 600; text-uppercase: uppercase; font-size: 0.75rem; letter-spacing: 0.5px; border-bottom: 1px solid var(--card-border); }
        .table-dark-custom td { border-bottom: 1px solid var(--card-border); padding: 0.85rem 0.75rem; }
        .tabela-sugestao-duplicata { background-color: rgba(245, 158, 11, 0.12) !important; }
        
        .tr-clickable { cursor: pointer; transition: background-color 0.15s ease-in-out; }
        .tr-clickable:hover { background-color: rgba(59, 130, 246, 0.1) !important; }

        .btn-quick-dark { background-color: #1e293b; border: 1px solid #334155; color: var(--text-secondary); font-size: 0.78rem; padding: 4px 12px; border-radius: 6px; }
        .btn-quick-dark:hover { background-color: var(--accent-blue); color: #ffffff; }

        .nav-tabs-dark { border-bottom: 1px solid var(--card-border); }
        .nav-tabs-dark .nav-link { color: var(--text-secondary); border: none; padding: 0.75rem 1.2rem; font-weight: 600; font-size: 0.88rem; }
        .nav-tabs-dark .nav-link.active { color: var(--text-primary); background: #162032; border-bottom: 2px solid var(--accent-blue); border-radius: 8px 8px 0 0; }
        .nav-tabs-dark .nav-link.active.tab-fora { border-bottom-color: var(--accent-amber); }

        .badge-purple { background: rgba(139, 92, 246, 0.2); color: #c084fc; border: 1px solid rgba(139, 92, 246, 0.4); }
        .badge-corp { background: rgba(245, 158, 11, 0.2); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.4); }
        .badge-reentrada { background: rgba(236, 72, 153, 0.2); color: #f472b6; border: 1px solid rgba(236, 72, 153, 0.4); }
        
        .sub-cartao { font-size: 0.68rem; color: #fbbf24; display: block; margin-top: 2px; }
    </style>
</head>
<body>

    <!-- NAVBAR -->
    <nav class="navbar navbar-expand-lg navbar-dark navbar-dark-custom sticky-top py-2 shadow">
        <div class="container-fluid px-4">
            <a class="navbar-brand d-flex align-items-center gap-2 fw-bold text-white" href="index.php">
                <i class="fa-solid fa-sliders text-primary fs-4"></i>
                <span>GESTÃO DE CONTROLE</span>
            </a>
            
            <div class="d-flex align-items-center gap-2">
                <div class="me-2 text-end d-none d-md-block">
                    <div class="fw-bold text-white small mb-0"><i class="fa-solid fa-user me-1 text-primary"></i><?= htmlspecialchars($_SESSION['user_name']) ?></div>
                    <small class="badge <?= $is_admin ? 'bg-danger' : 'bg-secondary' ?>" style="font-size: 0.6rem;"><?= strtoupper($_SESSION['user_role'] ?? 'operador') ?></small>
                </div>

                <?php if (empty($_SESSION['unidade'])): ?>
                    <!-- Usuário vê as duas unidades (admin / operador1): permite escolher o que sincronizar -->
                    <div class="dropdown">
                        <button type="button" class="btn btn-success btn-sm px-3 fw-semibold shadow-sm dropdown-toggle" id="btnSyncIncontrol" data-bs-toggle="dropdown" aria-expanded="false">
                            <i class="fa-solid fa-rotate me-1" id="iconSync"></i> Sincronizar InControl
                        </button>
                        <ul class="dropdown-menu dropdown-menu-dark dropdown-menu-end shadow" aria-labelledby="btnSyncIncontrol">
                            <li><a class="dropdown-item" href="#" onclick="event.preventDefault(); executarSincronizacao('AL,BA')"><i class="fa-solid fa-layer-group me-2 text-success"></i>Sincronizar Ambas (AL + BA)</a></li>
                            <li><hr class="dropdown-divider"></li>
                            <li><a class="dropdown-item" href="#" onclick="event.preventDefault(); executarSincronizacao('U1')"><i class="fa-solid fa-location-dot me-2 text-info"></i>Somente Unidade 1 (U1)</a></li>
                            <li><a class="dropdown-item" href="#" onclick="event.preventDefault(); executarSincronizacao('U2')"><i class="fa-solid fa-location-dot me-2 text-warning"></i>Somente Unidade 2 (U2)</a></li>
                        </ul>
                    </div>
                    <button type="button" class="btn btn-danger btn-sm px-3 fw-semibold shadow-sm d-none" id="btnCancelarSync" onclick="cancelarSincronizacao()">
                        <i class="fa-solid fa-stop me-1"></i> Parar
                    </button>
                <?php else: ?>
                    <!-- Usuário com unidade fixa (rh.unidade1 / rh.unidade2): botão único, sempre sincroniza a própria unidade -->
                    <button type="button" class="btn btn-success btn-sm px-3 fw-semibold shadow-sm" id="btnSyncIncontrol" onclick="executarSincronizacao('<?= htmlspecialchars($_SESSION['unidade']) ?>')">
                        <i class="fa-solid fa-rotate me-1" id="iconSync"></i> Sincronizar InControl
                    </button>
                    <button type="button" class="btn btn-danger btn-sm px-3 fw-semibold shadow-sm d-none" id="btnCancelarSync" onclick="cancelarSincronizacao()">
                        <i class="fa-solid fa-stop me-1"></i> Parar
                    </button>
                <?php endif; ?>

                <?php if ($is_admin): ?>
                    <button class="btn btn-outline-warning btn-sm px-3 fw-semibold shadow-sm" data-bs-toggle="modal" data-bs-target="#modalExcecoes">
                        <i class="fa-solid fa-user-gear me-1"></i> Isenções Silenciosas
                    </button>
                    <button class="btn btn-outline-info btn-sm px-3 fw-semibold shadow-sm" data-bs-toggle="modal" data-bs-target="#modalAuditoria">
                        <i class="fa-solid fa-clipboard-list me-1"></i> Auditoria
                    </button>
                    <button class="btn btn-outline-danger btn-sm px-3 fw-semibold shadow-sm position-relative" data-bs-toggle="modal" data-bs-target="#modalMesclarPessoas">
                        <i class="fa-solid fa-code-merge me-1"></i> Duplicados
                        <?php if (!empty($sugestoes_duplicatas)): ?>
                            <span class="position-absolute top-0 start-100 translate-middle badge rounded-pill bg-danger" style="font-size: 0.6rem;">
                                <?= count($sugestoes_duplicatas) ?>
                            </span>
                        <?php endif; ?>
                    </button>
                <?php endif; ?>

                <button class="btn btn-primary btn-sm px-3 fw-semibold shadow-sm" data-bs-toggle="modal" data-bs-target="#modalImport">
                    <i class="fa-solid fa-file-import me-1"></i> Importar Arquivo
                </button>
                
                <div class="vr bg-secondary opacity-50 mx-1 d-none d-md-block" style="height: 24px;"></div>
                <a href="index.php?action=logout" class="btn btn-sm btn-outline-danger px-2 py-1" title="Sair do Sistema">
                    <i class="fa-solid fa-power-off"></i>
                </a>
            </div>
        </div>
    </nav>

    <div class="container-fluid px-4 py-4">

        <?php if (!empty($msg_success)): ?>
            <div class="alert alert-success alert-dismissible fade show border-0 text-white shadow-sm mb-4 alerta-auto-dismiss" style="background-color: rgba(16, 185, 129, 0.2); border-left: 4px solid #10b981 !important;">
                <i class="fa-solid fa-circle-check me-2 text-success"></i> <?= $msg_success ?>
                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="alert"></button>
            </div>
        <?php endif; ?>
        <?php if (!empty($msg_mesclagem)): ?>
            <div class="alert alert-success alert-dismissible fade show border-0 text-white shadow-sm mb-4 alerta-auto-dismiss" style="background-color: rgba(16, 185, 129, 0.2); border-left: 4px solid #10b981 !important;">
                <i class="fa-solid fa-circle-check me-2 text-success"></i> <?= $msg_mesclagem ?>
                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="alert"></button>
            </div>
        <?php endif; ?>
        <?php if (!empty($erro_mesclagem)): ?>
            <div class="alert alert-danger alert-dismissible fade show border-0 text-white shadow-sm mb-4" style="background-color: rgba(239, 68, 68, 0.2); border-left: 4px solid #ef4444 !important;">
                <i class="fa-solid fa-triangle-exclamation me-2 text-danger"></i> <?= htmlspecialchars($erro_mesclagem) ?>
                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="alert"></button>
            </div>
        <?php endif; ?>
        <?php if (!empty($erro_importacao)): ?>
            <div class="alert alert-danger alert-dismissible fade show border-0 text-white shadow-sm mb-4" style="background-color: rgba(239, 68, 68, 0.2); border-left: 4px solid #ef4444 !important;">
                <i class="fa-solid fa-triangle-exclamation me-2 text-danger"></i> <?= htmlspecialchars($erro_importacao) ?>
                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="alert"></button>
            </div>
        <?php endif; ?>

        <?php if ($filtro_hora !== null): ?>
            <div class="alert border-0 text-white shadow-sm mb-4 d-flex align-items-center justify-content-between py-2 px-3" style="background: rgba(59, 130, 246, 0.2); border-left: 4px solid var(--accent-blue) !important;">
                <div class="d-flex align-items-center gap-2">
                    <i class="fa-solid fa-filter text-primary fs-5"></i>
                    <span>Filtrando acessos na faixa das <strong><?= sprintf("%02d:00 às %02d:59", $filtro_hora, $filtro_hora) ?></strong></span>
                </div>
                <a href="index.php?<?= getQueryString(['hora' => '']) ?>" class="btn btn-sm btn-outline-light"><i class="fa-solid fa-xmark me-1"></i>Remover Filtro</a>
            </div>
        <?php endif; ?>

        <!-- FILTROS COM ATALHOS E RELATÓRIO PDF -->
        <div class="card card-dark p-3 mb-4">
            <form method="GET" action="index.php" id="filterForm">
                <input type="hidden" name="aba" value="<?= htmlspecialchars($aba_atual) ?>">
                <?php if ($filtro_hora !== null): ?>
                    <input type="hidden" name="hora" value="<?= $filtro_hora ?>">
                <?php endif; ?>

                <div class="d-flex flex-wrap justify-content-between align-items-center mb-3 gap-2">
                    <h6 class="fw-bold m-0 text-secondary"><i class="fa-solid fa-filter me-2 text-primary"></i>Filtros de Pesquisa</h6>
                    
                    <div class="d-flex flex-wrap gap-2 align-items-center">
                        <div class="btn-group btn-group-sm">
                            <button type="button" class="btn btn-quick-dark fw-semibold" onclick="setQuickDate('ontem')"><i class="fa-solid fa-clock-rotate-left me-1"></i> Ontem</button>
                            <button type="button" class="btn btn-quick-dark fw-semibold" onclick="setQuickDate('7dias')"><i class="fa-solid fa-calendar-week me-1 text-warning"></i> 7 Dias</button>
                            <button type="button" class="btn btn-quick-dark fw-semibold" onclick="setQuickDate('mes')"><i class="fa-solid fa-calendar-days me-1 text-success"></i> Este Mês</button>
                            <button type="button" class="btn btn-quick-dark fw-semibold" onclick="setQuickDate('mespassado')"><i class="fa-solid fa-calendar-minus me-1 text-secondary"></i> Mês Passado</button>
                        </div>

                        <input type="date" id="dataRelatorioRapido" class="form-control form-control-sm form-control-dark" style="width: 150px;" title="Gera só a tabela dia-a-dia (Almoço/Janta/Ceia), sem o detalhe de cada funcionário">
                        <button type="button" class="btn btn-success btn-sm fw-bold px-3 shadow-sm" onclick="gerarRelatorioRapidoDia()">
                            <i class="fa-solid fa-bolt me-1"></i> Resumo Diário
                        </button>

                        <div class="dropdown">
                            <button type="button" class="btn btn-danger btn-sm fw-bold px-3 shadow-sm dropdown-toggle" data-bs-toggle="dropdown" aria-expanded="false">
                                <i class="fa-solid fa-file-pdf me-1"></i> Gerar Relatório PDF
                            </button>
                            <ul class="dropdown-menu dropdown-menu-end">
                                <li><a class="dropdown-item" href="index.php?<?= getQueryString(['export' => 'pdf', 'modo' => 'completo']) ?>" target="_blank"><i class="fa-solid fa-list-ul me-2 text-danger"></i>Relatório Completo <span class="d-block small text-muted">Cada pessoa com todas as batidas detalhadas</span></a></li>
                                <li><a class="dropdown-item" href="index.php?<?= getQueryString(['export' => 'pdf', 'modo' => 'rapido']) ?>" target="_blank"><i class="fa-solid fa-bolt me-2 text-warning"></i>Relatório Rápido <span class="d-block small text-muted">Só o resumo (Almoço/Janta/Ceia/Total) de cada pessoa</span></a></li>
                            </ul>
                        </div>
                    </div>
                </div>

                <div class="row g-2">
                    <div class="col-md-2">
                        <label class="form-label small fw-semibold text-secondary m-0">Buscar Por</label>
                        <input type="text" name="q" class="form-control form-control-sm form-control-dark" placeholder="Nome ou Matrícula..." value="<?= htmlspecialchars($search) ?>">
                    </div>
                    <div class="col-md-2">
                        <label class="form-label small fw-semibold text-secondary m-0">Data Inicial</label>
                        <input type="datetime-local" name="data_inicio" id="data_inicio" class="form-control form-control-sm form-control-dark" value="<?= htmlspecialchars($data_inicio) ?>">
                    </div>
                    <div class="col-md-2">
                        <label class="form-label small fw-semibold text-secondary m-0">Data Final</label>
                        <input type="datetime-local" name="data_fim" id="data_fim" class="form-control form-control-sm form-control-dark" value="<?= htmlspecialchars($data_fim) ?>">
                    </div>

                    <div class="col-md-2">
                        <label class="form-label small fw-semibold text-secondary m-0">Turnos / Refeições</label>
                        <div class="dropdown">
                            <button class="btn btn-sm form-control-dark w-100 text-start d-flex justify-content-between align-items-center dropdown-toggle" type="button" id="dropdownTurnos" data-bs-toggle="dropdown" data-bs-auto-close="outside" aria-expanded="false">
                                <span class="text-truncate">
                                    <?php
                                    if (empty($filtro_refeicoes)) {
                                        echo 'Todos os Turnos';
                                    } else {
                                        echo count($filtro_refeicoes) . ' Turno(s) Sel.';
                                    }
                                    ?>
                                </span>
                            </button>
                            <ul class="dropdown-menu dropdown-menu-dark p-2 border-secondary shadow w-100" aria-labelledby="dropdownTurnos">
                                <li>
                                    <div class="form-check my-1">
                                        <input class="form-check-input" type="checkbox" name="refeicoes[]" value="almoco" id="chk_almoco" <?= in_array('almoco', $filtro_refeicoes) ? 'checked' : '' ?>>
                                        <label class="form-check-label small text-white cursor-pointer" for="chk_almoco">☀️ Almoço (10:20 - 14:30)</label>
                                    </div>
                                </li>
                                <li>
                                    <div class="form-check my-1">
                                        <input class="form-check-input" type="checkbox" name="refeicoes[]" value="janta" id="chk_janta" <?= in_array('janta', $filtro_refeicoes) ? 'checked' : '' ?>>
                                        <label class="form-check-label small text-white cursor-pointer" for="chk_janta">🍲 Janta (18:00 - 20:00)</label>
                                    </div>
                                </li>
                                <li>
                                    <div class="form-check my-1">
                                        <input class="form-check-input" type="checkbox" name="refeicoes[]" value="ceia" id="chk_ceia" <?= in_array('ceia', $filtro_refeicoes) ? 'checked' : '' ?>>
                                        <label class="form-check-label small text-white cursor-pointer" for="chk_ceia">🌙 Ceia (22:30 - 02:00)</label>
                                    </div>
                                </li>
                                <li><hr class="dropdown-divider border-secondary my-1"></li>
                                <li>
                                    <div class="form-check my-1">
                                        <input class="form-check-input" type="checkbox" name="refeicoes[]" value="fora" id="chk_fora" <?= in_array('fora', $filtro_refeicoes) ? 'checked' : '' ?>>
                                        <label class="form-check-label small text-warning cursor-pointer" for="chk_fora">⚠️ Fora do Horário</label>
                                    </div>
                                </li>
                            </ul>
                        </div>
                    </div>

                    <?php if (empty($_SESSION['unidade'])): ?>
                    <div class="col-md-2">
                        <label class="form-label small fw-semibold text-secondary m-0">Unidade</label>
                        <select name="unidade_view" class="form-select form-select-sm form-select-dark">
                            <option value="" <?= $filtro_unidade_admin === '' ? 'selected' : '' ?>>Todas (AL + BA)</option>
                            <option value="U1" <?= $filtro_unidade_admin === 'U1' ? 'selected' : '' ?>>Somente Unidade 1 (U1)</option>
                            <option value="U2" <?= $filtro_unidade_admin === 'U2' ? 'selected' : '' ?>>Somente Unidade 2 (U2)</option>
                        </select>
                    </div>
                    <?php endif; ?>
                    <div class="col-md-2">
                        <label class="form-label small fw-semibold text-secondary m-0">Departamento</label>
                        <select name="depto" class="form-select form-select-sm form-select-dark">
                            <option value="">Todos os Deptos</option>
                            <?php foreach($lista_deptos as $d): ?>
                                <option value="<?= htmlspecialchars($d) ?>" <?= $filtro_depto === $d ? 'selected' : '' ?>><?= htmlspecialchars($d) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="col-md-2 d-flex align-items-end gap-1">
                        <button type="submit" class="btn btn-primary btn-sm w-100"><i class="fa-solid fa-magnifying-glass me-1"></i>Filtrar</button>
                        <a href="index.php" class="btn btn-outline-secondary btn-sm w-100 fw-semibold" title="Limpar todos os filtros"><i class="fa-solid fa-rotate-left me-1"></i>Limpar Filtros</a>
                    </div>
                </div>
            </form>
        </div>

        <!-- MÉTRICAS DO PAINEL WEB (7 CARDS) -->
        <div class="row g-3 mb-4">
            <div class="col-12 col-sm-6 col-md">
                <a href="index.php?<?= getQueryString(['aba' => 'no_horario', 'page' => 1]) ?>" class="card card-dark card-interactive p-3 h-100">
                    <div class="d-flex align-items-center justify-content-between">
                        <div>
                            <span class="text-secondary small fw-semibold text-uppercase" style="font-size: 0.68rem;">NO HORÁRIO</span>
                            <h3 class="fw-bold m-0 mt-1" style="color: var(--accent-blue);"><?= number_format($total_no_horario, 0, ',', '.') ?></h3>
                            <span class="badge mt-1" style="background: rgba(59, 130, 246, 0.2); color: #60a5fa; font-size: 0.65rem;">Entradas Permitidas</span>
                        </div>
                        <div class="p-2 rounded-3" style="background: rgba(59, 130, 246, 0.15); color: var(--accent-blue);">
                            <i class="fa-solid fa-utensils fs-4"></i>
                        </div>
                    </div>
                </a>
            </div>

            <div class="col-12 col-sm-6 col-md">
                <a href="index.php?<?= getQueryString(['aba' => 'fora_horario', 'page' => 1]) ?>" class="card card-dark card-interactive p-3 h-100">
                    <div class="d-flex align-items-center justify-content-between">
                        <div>
                            <span class="text-secondary small fw-semibold text-uppercase" style="font-size: 0.68rem;">FORA DO HORÁRIO</span>
                            <h3 class="fw-bold m-0 mt-1" style="color: var(--accent-amber);"><?= number_format($total_fora_horario, 0, ',', '.') ?></h3>
                            <span class="badge mt-1" style="background: rgba(245, 158, 11, 0.2); color: #fbbf24; font-size: 0.65rem;">Irregulares</span>
                        </div>
                        <div class="p-2 rounded-3" style="background: rgba(245, 158, 11, 0.15); color: var(--accent-amber);">
                            <i class="fa-solid fa-user-clock fs-4"></i>
                        </div>
                    </div>
                </a>
            </div>

            <div class="col-12 col-sm-6 col-md">
                <div class="card card-dark p-3 h-100">
                    <div class="d-flex align-items-center justify-content-between">
                        <div>
                            <span class="text-secondary small fw-semibold text-uppercase" style="font-size: 0.68rem;">PESSOAS ÚNICAS</span>
                            <h3 class="fw-bold m-0 mt-1" style="color: var(--accent-green);"><?= number_format($total_usuarios_filtrado, 0, ',', '.') ?></h3>
                            <span class="badge mt-1" style="background: rgba(16, 185, 129, 0.2); color: #6ee7b7; font-size: 0.65rem;">Pessoas Distintas</span>
                        </div>
                        <div class="p-2 rounded-3" style="background: rgba(16, 185, 129, 0.15); color: var(--accent-green);">
                            <i class="fa-solid fa-users fs-4"></i>
                        </div>
                    </div>
                </div>
            </div>

            <div class="col-12 col-sm-6 col-md">
                <div class="card card-dark p-3 h-100">
                    <div class="d-flex align-items-center justify-content-between">
                        <div>
                            <span class="text-secondary small fw-semibold text-uppercase" style="font-size: 0.68rem;">CARTÕES UTILIZADOS</span>
                            <h3 class="fw-bold m-0 mt-1" style="color: var(--accent-amber);"><?= number_format($total_cartoes_geral, 0, ',', '.') ?></h3>
                            <span class="badge mt-1" style="background: rgba(245, 158, 11, 0.2); color: #fbbf24; font-size: 0.65rem;">Refeitório / Corporativo</span>
                        </div>
                        <div class="p-2 rounded-3" style="background: rgba(245, 158, 11, 0.15); color: var(--accent-amber);">
                            <i class="fa-solid fa-credit-card fs-4"></i>
                        </div>
                    </div>
                </div>
            </div>

            <div class="col-12 col-sm-6 col-md">
                <div class="card card-dark p-3 h-100">
                    <div class="d-flex align-items-center justify-content-between">
                        <div>
                            <span class="text-secondary small fw-semibold text-uppercase" style="font-size: 0.68rem;">ALMOÇO</span>
                            <h3 class="fw-bold m-0 mt-1" style="color: var(--accent-purple);"><?= number_format($total_almoco, 0, ',', '.') ?></h3>
                            <span class="badge mt-1 text-truncate" style="background: rgba(139, 92, 246, 0.2); color: #c084fc; font-size: 0.63rem;">Refeições no turno do almoço</span>
                        </div>
                        <div class="p-2 rounded-3" style="background: rgba(139, 92, 246, 0.15); color: var(--accent-purple);">
                            <i class="fa-solid fa-utensils fs-4"></i>
                        </div>
                    </div>
                </div>
            </div>

            <div class="col-12 col-sm-6 col-md">
                <div class="card card-dark p-3 h-100">
                    <div class="d-flex align-items-center justify-content-between">
                        <div>
                            <span class="text-secondary small fw-semibold text-uppercase" style="font-size: 0.68rem;">JANTA</span>
                            <h3 class="fw-bold m-0 mt-1" style="color: var(--accent-blue);"><?= number_format($total_janta, 0, ',', '.') ?></h3>
                            <span class="badge mt-1 text-truncate" style="background: rgba(59, 130, 246, 0.2); color: #60a5fa; font-size: 0.63rem;">Refeições no turno da janta</span>
                        </div>
                        <div class="p-2 rounded-3" style="background: rgba(59, 130, 246, 0.15); color: var(--accent-blue);">
                            <i class="fa-solid fa-bowl-food fs-4"></i>
                        </div>
                    </div>
                </div>
            </div>

            <div class="col-12 col-sm-6 col-md">
                <div class="card card-dark p-3 h-100">
                    <div class="d-flex align-items-center justify-content-between">
                        <div>
                            <span class="text-secondary small fw-semibold text-uppercase" style="font-size: 0.68rem;">CEIA</span>
                            <h3 class="fw-bold m-0 mt-1" style="color: var(--accent-pink);"><?= number_format($total_ceia, 0, ',', '.') ?></h3>
                            <span class="badge mt-1 text-truncate" style="background: rgba(236, 72, 153, 0.2); color: #f472b6; font-size: 0.63rem;">Refeições no turno da ceia</span>
                        </div>
                        <div class="p-2 rounded-3" style="background: rgba(236, 72, 153, 0.15); color: var(--accent-pink);">
                            <i class="fa-solid fa-moon fs-4"></i>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <!-- RESUMO ISOLADO DIA A DIA (CLICÁVEL - TODAS AS COLUNAS) -->
        <div class="card card-dark p-3 mb-4">
            <div class="d-flex flex-wrap justify-content-between align-items-center mb-3 gap-2">
                <h6 class="fw-bold m-0 text-secondary">
                    <i class="fa-solid fa-calendar-days me-2 text-primary"></i>Resumo Isolado Dia a Dia (Detalhamento por Data com Uso de Cartões)
                </h6>
                <div class="d-flex align-items-center gap-2">
                    <span class="badge bg-primary-subtle text-primary border border-primary-subtle" id="badgeContagemDias">
                        <?= count($resumo_por_dia) ?> <?= count($resumo_por_dia) == 1 ? 'dia analisado' : 'dias analisados' ?>
                    </span>
                    <?php if (count($resumo_por_dia) > 8): ?>
                    <button type="button" id="btnToggleDias" class="btn btn-quick-dark btn-sm fw-semibold" onclick="toggleResumoDias()">
                        <i class="fa-solid fa-chevron-down me-1" id="iconToggleDias"></i>
                        <span id="txtToggleDias">Expandir Todos</span>
                    </button>
                    <?php endif; ?>
                </div>
            </div>

            <!-- Barra de filtros da tabela de dias (client-side, não recarrega a página) -->
            <div class="row g-2 align-items-end mb-3 p-2 rounded-3" style="background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.06);">
                <div class="col-6 col-md-2">
                    <label class="form-label small fw-semibold text-secondary m-0">Buscar Data</label>
                    <input type="text" id="filtroDiasData" class="form-control form-control-sm form-control-dark" placeholder="Ex: 08/2026 ou 15/08" oninput="filtrarLinhasDias()">
                </div>
                <div class="col-6 col-md-2">
                    <label class="form-label small fw-semibold text-secondary m-0">Ordenar por</label>
                    <select id="filtroDiasOrdenar" class="form-select form-select-sm form-select-dark" onchange="filtrarLinhasDias()">
                        <option value="data">Data</option>
                        <option value="almoco">Almoço</option>
                        <option value="janta">Janta</option>
                        <option value="ceia">Ceia</option>
                        <option value="fora">Fora do Horário</option>
                        <option value="cartoes">Total Cartões</option>
                        <option value="pessoas">Pessoas Únicas</option>
                        <option value="total">Total do Dia</option>
                    </select>
                </div>
                <div class="col-6 col-md-2">
                    <label class="form-label small fw-semibold text-secondary m-0">Ordem</label>
                    <select id="filtroDiasOrdem" class="form-select form-select-sm form-select-dark" onchange="filtrarLinhasDias()">
                        <option value="desc">Mais recente / maior</option>
                        <option value="asc">Mais antigo / menor</option>
                    </select>
                </div>
                <div class="col-6 col-md-2">
                    <label class="form-label small fw-semibold text-secondary m-0">Mín. Total do Dia</label>
                    <input type="number" min="0" id="filtroDiasMinTotal" class="form-control form-control-sm form-control-dark" placeholder="0" oninput="filtrarLinhasDias()">
                </div>
                <div class="col-6 col-md-3 d-flex align-items-center gap-3">
                    <div class="form-check m-0">
                        <input class="form-check-input" type="checkbox" id="filtroDiasSoForaHorario" onchange="filtrarLinhasDias()">
                        <label class="form-check-label small text-warning cursor-pointer" for="filtroDiasSoForaHorario">Só com Fora Horário</label>
                    </div>
                </div>
                <div class="col-6 col-md-1 d-flex align-items-end">
                    <button type="button" class="btn btn-outline-secondary btn-sm w-100 fw-semibold" title="Limpar filtros desta tabela" onclick="limparFiltrosDias()">
                        <i class="fa-solid fa-rotate-left"></i>
                    </button>
                </div>
            </div>

            <div class="table-responsive rounded-3 border border-secondary-subtle">
                <table class="table table-dark-custom align-middle mb-0 text-center">
                    <thead>
                        <tr>
                            <th class="text-start ps-3">Data</th>
                            <th>☀️ Almoço</th>
                            <th>🍲 Janta</th>
                            <th>🌙 Ceia</th>
                            <th>⚠️ Fora Horário</th>
                            <th style="color: var(--accent-amber);">💳 Total Cartões</th>
                            <th style="color: var(--accent-green);">👥 Pessoas Únicas</th>
                            <th>Total do Dia</th>
                            <th class="pe-3 text-end">Ação</th>
                        </tr>
                    </thead>
                    <tbody id="corpoResumoDias">
                        <?php if (!empty($resumo_por_dia_tela)): ?>
                            <?php $idx_dia = 0; foreach($resumo_por_dia_tela as $d_str => $r_dia):
                                $total_dia = $r_dia['no_horario'] + $r_dia['fora_horario'];
                                $qtd_unicos = count($r_dia['usuarios']);
                                $linha_extra = $idx_dia >= 8;
                                $idx_dia++;
                                $data_fmt = date('d/m/Y', strtotime($d_str));
                            ?>
                            <tr class="tr-clickable <?= $linha_extra ? 'd-none dia-extra' : '' ?>"
                                onclick="filtrarDiaIsolado('<?= $d_str ?>')"
                                title="Filtrar do dia <?= $data_fmt ?> (10:20) até o dia seguinte (03:00)"
                                data-data="<?= $d_str ?>"
                                data-data-fmt="<?= $data_fmt ?>"
                                data-almoco="<?= $r_dia['almoco'] ?>"
                                data-janta="<?= $r_dia['janta'] ?>"
                                data-ceia="<?= $r_dia['ceia'] ?>"
                                data-fora="<?= $r_dia['fora_horario'] ?>"
                                data-cartoes="<?= $r_dia['cartao_total_dia'] ?>"
                                data-pessoas="<?= $qtd_unicos ?>"
                                data-total="<?= $total_dia ?>">
                                <td class="text-start ps-3 fw-bold text-white">
                                    <i class="fa-regular fa-calendar me-2 text-primary"></i><?= $data_fmt ?>
                                </td>
                                <td>
                                    <span class="badge bg-primary-subtle text-primary border border-primary-subtle px-2 py-1"><?= $r_dia['almoco'] ?></span>
                                    <?php if ($r_dia['almoco_cartao'] > 0): ?>
                                        <span class="sub-cartao"><i class="fa-solid fa-credit-card"></i> <?= $r_dia['almoco_cartao'] ?></span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <span class="badge bg-warning-subtle text-warning border border-warning-subtle px-2 py-1"><?= $r_dia['janta'] ?></span>
                                    <?php if ($r_dia['janta_cartao'] > 0): ?>
                                        <span class="sub-cartao"><i class="fa-solid fa-credit-card"></i> <?= $r_dia['janta_cartao'] ?></span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <span class="badge badge-purple px-2 py-1"><?= $r_dia['ceia'] ?></span>
                                    <?php if ($r_dia['ceia_cartao'] > 0): ?>
                                        <span class="sub-cartao"><i class="fa-solid fa-credit-card"></i> <?= $r_dia['ceia_cartao'] ?></span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <span class="badge bg-secondary text-warning border border-warning-subtle px-2 py-1"><?= $r_dia['fora_horario'] ?></span>
                                </td>
                                <td>
                                    <span class="badge badge-corp px-2 py-1"><?= $r_dia['cartao_total_dia'] ?></span>
                                </td>
                                <td>
                                    <span class="badge" style="background: rgba(16, 185, 129, 0.15); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, 0.3);"><?= $qtd_unicos ?></span>
                                </td>
                                <td class="fw-bold text-white fs-6">
                                    <?= $total_dia ?>
                                </td>
                                <td class="pe-3 text-end">
                                    <button type="button" class="btn btn-xs btn-outline-info py-0 px-2" style="font-size: 0.72rem;" onclick="event.stopPropagation(); filtrarDiaIsolado('<?= $d_str ?>')">
                                        <i class="fa-solid fa-magnifying-glass me-1"></i>Ver Dia
                                    </button>
                                </td>
                            </tr>
                            <?php endforeach; ?>
                        <?php else: ?>
                            <tr>
                                <td colspan="9" class="text-center py-3 text-secondary">Nenhum dado diário encontrado para este período.</td>
                            </tr>
                        <?php endif; ?>
                    </tbody>
                </table>
                <div id="msgSemResultadoDias" class="text-center py-3 text-secondary d-none">
                    <i class="fa-solid fa-filter-circle-xmark me-1"></i>Nenhum dia corresponde aos filtros aplicados.
                </div>
            </div>
        </div>

        <!-- GRÁFICOS -->
        <div class="row g-3 mb-4">
            <div class="col-md-8">
                <div class="card card-dark p-3 h-100">
                    <div class="d-flex justify-content-between align-items-center mb-2">
                        <h6 class="fw-bold text-secondary m-0"><i class="fa-solid fa-clock me-2 text-primary"></i>Distribuição por Hora (00h às 23h)</h6>
                        <small class="text-white" style="font-size: 0.75rem; opacity: 0.85;"><i class="fa-solid fa-mouse-pointer me-1 text-primary"></i>Clique em uma barra para filtrar</small>
                    </div>
                    <div style="height: 220px;"><canvas id="chartPicos24h"></canvas></div>
                </div>
            </div>
            <div class="col-md-4">
                <div class="card card-dark p-3 h-100">
                    <h6 class="fw-bold text-secondary mb-2"><i class="fa-solid fa-chart-pie me-2 text-primary"></i>Por Departamento</h6>
                    <div style="height: 220px;"><canvas id="chartDeptos"></canvas></div>
                </div>
            </div>
        </div>

        <!-- TABELA PRINCIPAL DO PAINEL -->
        <div class="card card-dark">
            <div class="card-header bg-transparent pt-3 pb-0 border-bottom-0">
                <ul class="nav nav-tabs nav-tabs-dark">
                    <li class="nav-item">
                        <a class="nav-link <?= $aba_atual === 'no_horario' ? 'active' : '' ?>" href="index.php?<?= getQueryString(['aba' => 'no_horario', 'page' => 1]) ?>">
                            <i class="fa-solid fa-circle-check me-2 text-success"></i>No Horário (<?= number_format($total_no_horario, 0, ',', '.') ?>)
                        </a>
                    </li>
                    <li class="nav-item">
                        <a class="nav-link tab-fora <?= $aba_atual === 'fora_horario' ? 'active' : '' ?>" href="index.php?<?= getQueryString(['aba' => 'fora_horario', 'page' => 1]) ?>" style="color: <?= $aba_atual === 'fora_horario' ? 'var(--accent-amber)' : '' ?>;">
                            <i class="fa-solid fa-triangle-exclamation me-2 text-warning"></i>Fora do Horário (<?= number_format($total_fora_horario, 0, ',', '.') ?>)
                        </a>
                    </li>
                    <li class="nav-item">
                        <a class="nav-link <?= $aba_atual === 'reentradas' ? 'active' : '' ?>" href="index.php?<?= getQueryString(['aba' => 'reentradas', 'page' => 1]) ?>">
                            <i class="fa-solid fa-arrow-rotate-right me-2 text-pink"></i>Reentradas Auditadas (<?= number_format($total_reentradas, 0, ',', '.') ?>)
                        </a>
                    </li>
                </ul>
            </div>

            <div class="card-body p-0">
                <div class="p-3 border-bottom d-flex flex-wrap justify-content-between align-items-center gap-2" style="border-color: var(--card-border) !important;">
                    <div class="small text-secondary">
                        Exibindo de <strong><?= $inicio_exibicao ?></strong> a <strong><?= $fim_exibicao ?></strong> de <strong><?= number_format($total_exibicao_aba, 0, ',', '.') ?></strong> entradas válidas
                    </div>

                    <div class="d-flex align-items-center gap-2">
                        <label class="small text-secondary fw-semibold m-0">Exibir por página:</label>
                        <select class="form-select form-select-sm form-select-dark" style="width: auto;" onchange="location.href='index.php?<?= getQueryString(['page' => 1]) ?>&limit=' + this.value">
                            <option value="25" <?= $limit_param == '25' ? 'selected' : '' ?>>25</option>
                            <option value="50" <?= $limit_param == '50' ? 'selected' : '' ?>>50</option>
                            <option value="100" <?= $limit_param == '100' ? 'selected' : '' ?>>100</option>
                            <option value="250" <?= $limit_param == '250' ? 'selected' : '' ?>>250</option>
                            <option value="all" <?= $limit_param == 'all' ? 'selected' : '' ?>>Todos</option>
                        </select>
                    </div>
                </div>

                <div class="table-responsive">
                    <table class="table table-dark-custom align-middle mb-0">
                        <thead>
                            <tr>
                                <th class="ps-4">Usuário / Cartão</th>
                                <th>Matrícula</th>
                                <th>Departamento</th>
                                <th>Turno / Janela</th>
                                <th>Status do Acesso</th>
                                <th>Horário</th>
                                <th class="pe-4 text-end">Dispositivo</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php if (!empty($registros)): ?>
                                <?php foreach($registros as $r): 
                                    $turno = getTurnoRefeicao($r['data_hora']);
                                    $nome_user = $r['usuario_nome'];
                                    $e_corp = isCartaoCorporativo($nome_user);
                                    
                                    $is_isento_horario   = in_array($nome_user, $isentos_horario);
                                    $is_isento_reentrada = in_array($nome_user, $isentos_reentrada);

                                    $data_dia = date('Y-m-d', strtotime($r['data_hora']));
                                    $acessos_dia = $historico_usuarios_dia[$nome_user][$data_dia] ?? [];

                                    // Enriquece o registro principal e a linha do tempo com o horário de saída
                                    // (calculado a partir do mapa de saídas já corrigido para não sofrer com os filtros de turno)
                                    $r_com_saida = $r;
                                    $r_com_saida['horario_saida'] = obterHorarioSaida($nome_user, strtotime($r['data_hora']), $saidas_map_usr);

                                    $acessos_dia_com_saida = array_map(function($item) use ($nome_user, $saidas_map_usr) {
                                        $item['horario_saida'] = isRegistroSaida($item['ponto_acesso'] ?? '', $item['dispositivo'] ?? '')
                                            ? null
                                            : obterHorarioSaida($nome_user, strtotime($item['data_hora']), $saidas_map_usr);
                                        return $item;
                                    }, $acessos_dia);

                                    // A classificação (se essa linha é reentrada ou não) já foi decidida
                                    // uma única vez, lá no processamento principal — usa exatamente o
                                    // mesmo resultado aqui, em vez de recalcular com outra lógica (que
                                    // divergia em casos cruzando a meia-noite, ex.: ceia).
                                    $is_reentrada_valida = isset($r['_diff_reentrada_segundos']);
                                    $reentrada_texto = '';
                                    if ($is_reentrada_valida) {
                                        $diff_minutos = round($r['_diff_reentrada_segundos'] / 60);
                                        if ($diff_minutos >= 60) {
                                            $hrs = floor($diff_minutos / 60);
                                            $mns = $diff_minutos % 60;
                                            $reentrada_texto = "Reentrada em {$hrs}h" . ($mns > 0 ? " {$mns}m" : "");
                                        } else {
                                            $reentrada_texto = "Reentrada em {$diff_minutos}m";
                                        }
                                    }
                                ?>
                                <tr class="tr-clickable" onclick='abrirModalDetalhesAcesso(<?= json_encode($r_com_saida) ?>, <?= json_encode($acessos_dia_com_saida) ?>, <?= json_encode($is_isento_horario || $is_isento_reentrada) ?>)'>
                                    <td class="ps-4">
                                        <div class="d-flex align-items-center gap-3">
                                            <div class="avatar-initial-dark">
                                                <?= $e_corp ? '<i class="fa-solid fa-credit-card"></i>' : getIniciais($nome_user) ?>
                                            </div>
                                            <div>
                                                <div class="fw-bold text-white d-flex align-items-center gap-2">
                                                    <?= htmlspecialchars($nome_user) ?>
                                                    <?php if (!empty($r['unidade'])): ?>
                                                        <span class="badge py-1 px-2" style="font-size: 0.6rem; background: <?= $r['unidade'] === 'U2' ? 'rgba(236,72,153,0.15)' : 'rgba(59,130,246,0.15)' ?>; color: <?= $r['unidade'] === 'U2' ? '#f472b6' : '#60a5fa' ?>; border: 1px solid <?= $r['unidade'] === 'U2' ? 'rgba(236,72,153,0.3)' : 'rgba(59,130,246,0.3)' ?>;">
                                                            <i class="fa-solid fa-location-dot me-1"></i><?= htmlspecialchars($r['unidade']) ?>
                                                        </span>
                                                    <?php endif; ?>
                                                    <?php if ($e_corp): ?>
                                                        <span class="badge badge-corp py-1 px-2" style="font-size: 0.65rem;"><i class="fa-solid fa-building me-1"></i>Corporativo</span>
                                                    <?php endif; ?>
                                                </div>
                                                <small class="text-secondary" style="font-size: 0.75rem;"><i class="fa-solid fa-id-card me-1"></i><?= htmlspecialchars($r['credencial_tipo']) ?></small>
                                            </div>
                                        </div>
                                    </td>
                                    <td>
                                        <span class="badge bg-dark text-secondary border border-secondary"><?= !empty($r['matricula']) ? htmlspecialchars($r['matricula']) : '-' ?></span>
                                    </td>
                                    <td>
                                        <span class="badge" style="background: rgba(59, 130, 246, 0.15); color: #60a5fa; border: 1px solid rgba(59, 130, 246, 0.3);"><?= htmlspecialchars($r['departamento']) ?></span>
                                    </td>
                                    <td>
                                        <?php if ($turno['cor'] === 'warning'): ?>
                                            <span class="badge bg-warning-subtle text-warning border border-warning-subtle">
                                                <i class="fa-solid <?= $turno['icone'] ?> me-1"></i> <?= $turno['nome'] ?>
                                            </span>
                                        <?php elseif ($turno['cor'] === 'purple'): ?>
                                            <span class="badge badge-purple">
                                                <i class="fa-solid <?= $turno['icone'] ?> me-1"></i> <?= $turno['nome'] ?>
                                            </span>
                                        <?php elseif ($turno['cor'] === 'info'): ?>
                                            <span class="badge bg-info-subtle text-info border border-info-subtle">
                                                <i class="fa-solid <?= $turno['icone'] ?> me-1"></i> <?= $turno['nome'] ?>
                                            </span>
                                        <?php else: ?>
                                            <span class="badge bg-primary-subtle text-primary border border-primary-subtle">
                                                <i class="fa-solid fa-utensils me-1"></i> <?= $turno['nome'] === 'Fora de Horário' ? 'Acesso Liberado' : $turno['nome'] ?>
                                            </span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <?php if ($e_corp): ?>
                                            <span class="badge badge-corp py-1 px-2" style="font-size: 0.7rem;">
                                                <i class="fa-solid fa-building me-1"></i> Liberado (Uso Livre)
                                            </span>
                                        <?php elseif ($is_reentrada_valida): ?>
                                            <span class="badge badge-reentrada py-1 px-2" style="font-size: 0.7rem;">
                                                <i class="fa-solid fa-triangle-exclamation me-1"></i> 2ª Entrada (<?= $reentrada_texto ?>)
                                            </span>
                                        <?php else: ?>
                                            <span class="badge" style="background: rgba(16, 185, 129, 0.15); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, 0.3);">
                                                <i class="fa-solid fa-check me-1"></i> Acesso Registrado
                                            </span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <span class="fw-semibold text-light">
                                            <?= date('d/m/Y H:i:s', strtotime($r['data_hora'])) ?>
                                        </span>
                                    </td>
                                    <td class="pe-4 text-end small text-secondary">
                                        <?= htmlspecialchars($r['dispositivo']) ?>
                                    </td>
                                </tr>
                                <?php endforeach; ?>
                            <?php else: ?>
                                <tr>
                                    <td colspan="7" class="text-center py-5 text-secondary">
                                        <i class="fa-solid fa-magnifying-glass fs-2 d-block mb-2 opacity-50"></i>
                                        Nenhum registro encontrado para estes filtros.
                                    </td>
                                </tr>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>

                <!-- PAGINAÇÃO -->
                <?php if ($total_pages > 1 && $limit_param !== 'all'): ?>
                <div class="card-footer bg-transparent border-top py-3 d-flex justify-content-between align-items-center" style="border-color: var(--card-border) !important;">
                    <span class="small text-secondary">Página <strong><?= $page ?></strong> de <strong><?= $total_pages ?></strong></span>
                    <nav>
                        <ul class="pagination pagination-sm pagination-dark m-0">
                            <li class="page-item <?= ($page <= 1) ? 'disabled' : '' ?>">
                                <a class="page-link" href="index.php?<?= getQueryString(['page' => $page - 1]) ?>"><i class="fa-solid fa-chevron-left"></i></a>
                            </li>
                            <?php
                            $start_p = max(1, $page - 2);
                            $end_p = min($total_pages, $page + 2);
                            for ($p = $start_p; $p <= $end_p; $p++):
                            ?>
                                <li class="page-item <?= ($p == $page) ? 'active' : '' ?>">
                                    <a class="page-link" href="index.php?<?= getQueryString(['page' => $p]) ?>"><?= $p ?></a>
                                </li>
                            <?php endfor; ?>
                            <li class="page-item <?= ($page >= $total_pages) ? 'disabled' : '' ?>">
                                <a class="page-link" href="index.php?<?= getQueryString(['page' => $page + 1]) ?>"><i class="fa-solid fa-chevron-right"></i></a>
                            </li>
                        </ul>
                    </nav>
                </div>
                <?php endif; ?>
            </div>
        </div>

    </div>

    <!-- MODAL DE DETALHES COMPLETO -->
    <div class="modal fade" id="modalDetalhesAcesso" tabindex="-1">
        <div class="modal-dialog modal-lg modal-dialog-centered">
            <div class="modal-content" style="background-color: var(--card-dark); border: 1px solid var(--card-border); color: #fff;">
                
                <div class="modal-header border-bottom border-secondary-subtle py-3">
                    <div class="d-flex align-items-center gap-3">
                        <div class="avatar-initial-dark fs-5" id="mAvatar" style="width: 48px; height: 48px;">--</div>
                        <div>
                            <h5 class="modal-title fw-bold text-white m-0" id="mNomeUsuario">Nome do Usuário</h5>
                            <small class="text-secondary" id="mSubTitulo">Matrícula e Departamento</small>
                        </div>
                    </div>
                    <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
                </div>

                <div class="modal-body p-4">
                    <div class="row g-3 mb-3">
                        <div class="col-md-3">
                            <div class="p-3 rounded-3" style="background: rgba(255,255,255,0.03); border: 1px solid var(--card-border);">
                                <small class="text-secondary d-block">Data e Hora do Acesso</small>
                                <span class="fw-bold text-light fs-6" id="mDataHora">--</span>
                            </div>
                        </div>
                        <div class="col-md-3">
                            <div class="p-3 rounded-3" style="background: rgba(255,255,255,0.03); border: 1px solid var(--card-border);">
                                <small class="text-secondary d-block">Horário de Saída</small>
                                <span class="fw-bold" style="color: #f87171;" id="mHorarioSaida">--</span>
                            </div>
                        </div>
                        <div class="col-md-3">
                            <div class="p-3 rounded-3" style="background: rgba(255,255,255,0.03); border: 1px solid var(--card-border);">
                                <small class="text-secondary d-block">Tipo de Credencial</small>
                                <span class="fw-semibold text-light" id="mTipoCredencial">--</span>
                            </div>
                        </div>
                        <div class="col-md-3">
                            <div class="p-3 rounded-3" style="background: rgba(255,255,255,0.03); border: 1px solid var(--card-border);">
                                <small class="text-secondary d-block">Ponto de Acesso</small>
                                <span class="fw-semibold text-light" id="mPontoAcesso">--</span>
                            </div>
                        </div>
                    </div>

                    <?php if ($is_admin): ?>
                        <div id="mAdminActionBox" class="p-3 rounded-3 mb-3 border border-secondary" style="background: rgba(59, 130, 246, 0.05);">
                            <div class="d-flex align-items-center justify-content-between">
                                <div>
                                    <strong class="text-white small d-block"><i class="fa-solid fa-user-gear me-1 text-warning"></i> Painel Admin - Isenção Silenciosa</strong>
                                    <span class="text-secondary small">Aplica regras especiais para este usuário (invisível na tela).</span>
                                </div>
                                <form method="POST" action="index.php" id="formQuickExcecao">
                                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
                                    <input type="hidden" name="nome_usuario_excecao" id="mInputQuickNome">
                                    <input type="hidden" name="tipo_isencao" value="horario_apenas">
                                    <button type="submit" name="btn_add_excecao" class="btn btn-sm btn-outline-warning fw-semibold" id="mBtnAddIsencao">
                                        <i class="fa-solid fa-truck me-1"></i> Isentar Horário (Motorista)
                                    </button>
                                </form>
                            </div>
                        </div>
                    <?php endif; ?>

                    <h6 class="fw-bold text-secondary mb-2 mt-4 d-flex align-items-center gap-2">
                        <i class="fa-solid fa-clock-rotate-left text-primary"></i>
                        Linha do Tempo de Entradas do Dia (<span id="mDataExtenso"></span>)
                    </h6>
                    
                    <div class="table-responsive rounded-3 border border-secondary-subtle">
                        <table class="table table-dark-custom align-middle mb-0">
                            <thead>
                                <tr>
                                    <th class="ps-3">#</th>
                                    <th>Ponto de Acesso</th>
                                    <th>Horário</th>
                                    <th>Saída</th>
                                    <th>Turno / Janela</th>
                                    <th>Equipamento</th>
                                </tr>
                            </thead>
                            <tbody id="mLinhaTempoCorpo">
                            </tbody>
                        </table>
                    </div>
                </div>

                <div class="modal-footer border-top border-secondary-subtle py-2">
                    <button type="button" class="btn btn-secondary btn-sm px-4" data-bs-dismiss="modal">Fechar</button>
                </div>
            </div>
        </div>
    </div>

    <?php if ($is_admin): ?>
    <!-- MODAL CONFIGURAÇÃO DE ISENÇÕES -->
    <div class="modal fade" id="modalExcecoes" tabindex="-1">
        <div class="modal-dialog modal-lg">
            <div class="modal-content" style="background-color: var(--card-dark); border: 1px solid var(--card-border); color: #fff;">
                <div class="modal-header border-bottom border-secondary-subtle">
                    <h5 class="modal-title fw-bold text-warning"><i class="fa-solid fa-user-gear me-2"></i>Gerenciar Isenções Silenciosas</h5>
                    <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body p-4">
                    <p class="text-secondary small mb-3">Defina permissões especiais para usuários específicos.</p>
                    
                    <form action="index.php" method="POST" class="row g-2 mb-4 p-3 rounded-3" style="background: rgba(255,255,255,0.03); border: 1px solid var(--card-border);">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
                        <div class="col-md-4">
                            <label class="form-label small text-secondary">Selecionar Usuário</label>
                            <select name="nome_usuario_excecao" class="form-select form-select-dark form-select-sm" required>
                                <option value="">-- Selecione o Usuário --</option>
                                <?php foreach($lista_todos_usuarios as $usr_opt): ?>
                                    <option value="<?= htmlspecialchars($usr_opt) ?>"><?= htmlspecialchars($usr_opt) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="col-md-4">
                            <label class="form-label small text-secondary">Regra de Isenção</label>
                            <select name="tipo_isencao" class="form-select form-select-dark form-select-sm" required>
                                <option value="horario_apenas">🚚 Apenas Horário (Ex: Motoristas)</option>
                                <option value="reentrada_apenas">🔄 Apenas Reentrada (Livre Reentrada)</option>
                                <option value="total">🌟 Isenção Total</option>
                            </select>
                        </div>
                        <div class="col-md-2">
                            <label class="form-label small text-secondary">Motivo</label>
                            <input type="text" name="motivo_excecao" class="form-control form-control-dark form-control-sm" placeholder="Ex: Motorista">
                        </div>
                        <div class="col-md-2 d-flex align-items-end">
                            <button type="submit" name="btn_add_excecao" class="btn btn-warning btn-sm w-100 fw-semibold"><i class="fa-solid fa-plus me-1"></i> Adicionar</button>
                        </div>
                    </form>

                    <h6 class="fw-bold text-secondary mb-3">Pessoas Isentas Cadastradas (<?= count($lista_excecoes_db) ?>)</h6>
                    
                    <div class="table-responsive rounded-3 border border-secondary-subtle" style="max-height: 250px;">
                        <table class="table table-dark-custom align-middle mb-0">
                            <thead>
                                <tr>
                                    <th class="ps-3">Nome do Usuário</th>
                                    <th>Regra Aplicada</th>
                                    <th>Motivo</th>
                                    <th>Data Cadastro</th>
                                    <th class="text-end pe-3">Ações</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php if (!empty($lista_excecoes_db)): ?>
                                    <?php foreach ($lista_excecoes_db as $exc): 
                                        $tp = $exc['tipo_isencao'] ?? 'total';
                                        $lbl = 'Isenção Total';
                                        if ($tp === 'horario_apenas') $lbl = '🚚 Isento de Horário';
                                        elseif ($tp === 'reentrada_apenas') $lbl = '🔄 Isento de Reentrada';
                                    ?>
                                        <tr>
                                            <td class="ps-3 fw-bold text-white"><?= htmlspecialchars($exc['usuario_nome']) ?></td>
                                            <td><span class="badge bg-secondary"><?= $lbl ?></span></td>
                                            <td class="text-secondary small"><?= htmlspecialchars($exc['motivo']) ?></td>
                                            <td class="small text-secondary"><?= date('d/m/Y H:i', strtotime($exc['criado_em'])) ?></td>
                                            <td class="text-end pe-3">
                                                <form method="POST" action="index.php" style="display:inline-block;" onsubmit="return confirm('Deseja remover a isenção deste usuário?');">
                                                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
                                                    <input type="hidden" name="excecao_id" value="<?= $exc['id'] ?>">
                                                    <button type="submit" name="btn_del_excecao" class="btn btn-outline-danger btn-sm py-0 px-2"><i class="fa-solid fa-trash-can"></i></button>
                                                </form>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php else: ?>
                                    <tr>
                                        <td colspan="5" class="text-center py-4 text-secondary">Nenhuma pessoa cadastrada.</td>
                                    </tr>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- MODAL DE AUDITORIA -->
    <div class="modal fade" id="modalAuditoria" tabindex="-1">
        <div class="modal-dialog modal-lg modal-dialog-scrollable">
            <div class="modal-content" style="background-color: var(--card-dark); border: 1px solid var(--card-border); color: #fff;">
                <div class="modal-header border-bottom border-secondary-subtle">
                    <h5 class="modal-title fw-bold text-info"><i class="fa-solid fa-clipboard-list me-2"></i>Log de Auditoria</h5>
                    <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body p-3">
                    <div class="table-responsive rounded-3 border border-secondary-subtle">
                        <table class="table table-dark-custom align-middle mb-0">
                            <thead>
                                <tr>
                                    <th class="ps-3">Data/Hora</th>
                                    <th>Usuário</th>
                                    <th>Ação</th>
                                    <th>Detalhes</th>
                                    <th class="pe-3">IP</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php if (!empty($lista_auditoria)): ?>
                                    <?php foreach ($lista_auditoria as $aud): ?>
                                        <tr>
                                            <td class="ps-3 small text-secondary"><?= date('d/m/Y H:i:s', strtotime($aud['criado_em'])) ?></td>
                                            <td class="fw-bold text-white"><?= htmlspecialchars($aud['usuario']) ?></td>
                                            <td><span class="badge bg-primary-subtle text-primary border border-primary-subtle"><?= htmlspecialchars($aud['acao']) ?></span></td>
                                            <td class="small text-secondary"><?= htmlspecialchars($aud['detalhes'] ?? '-') ?></td>
                                            <td class="pe-3 small text-secondary"><?= htmlspecialchars($aud['ip'] ?? '-') ?></td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php else: ?>
                                    <tr>
                                        <td colspan="5" class="text-center py-4 text-secondary">Nenhum registro de auditoria encontrado.</td>
                                    </tr>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
                <div class="modal-footer border-top border-secondary-subtle py-2">
                    <button type="button" class="btn btn-secondary btn-sm px-4" data-bs-dismiss="modal">Fechar</button>
                </div>
            </div>
        </div>
    </div>

    <!-- MODAL DE MESCLAGEM DE PESSOAS DUPLICADAS -->
    <div class="modal fade" id="modalMesclarPessoas" tabindex="-1">
        <div class="modal-dialog modal-xl modal-dialog-scrollable">
            <div class="modal-content" style="background-color: var(--card-dark); border: 1px solid var(--card-border); color: #fff;">
                <form method="POST" action="index.php<?= !empty($_GET) ? '?' . htmlspecialchars(http_build_query($_GET)) : '' ?>" id="formMesclarPessoas" onsubmit="return validarFormMesclagem();">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
                    <div class="modal-header border-bottom border-secondary-subtle">
                        <h5 class="modal-title fw-bold text-danger"><i class="fa-solid fa-code-merge me-2"></i>Mesclar Pessoas Duplicadas</h5>
                        <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
                    </div>
                    <div class="modal-body p-4">
                        <p class="text-secondary small mb-1">
                            Marque duas ou mais pessoas que na verdade são o mesmo funcionário (ex.: nome truncado pelo
                            equipamento facial) e escolha qual delas é a <strong>principal</strong> — o histórico das
                            outras é reescrito com o nome, matrícula e departamento da principal. Linhas em amarelo são
                            sugestões automáticas (mesma matrícula, ou um nome é prefixo do outro); confira antes de mesclar.
                        </p>
                        <p class="text-danger small mb-3"><i class="fa-solid fa-triangle-exclamation me-1"></i>Essa ação reescreve o histórico de acessos e não tem um botão de desfazer — só reverter manualmente pelo log de mesclagens.</p>

                        <div class="d-flex gap-2 mb-3">
                            <input type="text" id="buscaPessoasMesclar" class="form-control form-control-dark form-control-sm" placeholder="Buscar por nome...">
                            <?php if (empty($_SESSION['unidade'])): ?>
                            <select id="filtroFilialMesclar" class="form-select form-select-dark form-select-sm" style="max-width: 180px;">
                                <option value="">Todas as filiais</option>
                                <option value="U1">Somente AL</option>
                                <option value="U2">Somente BA</option>
                            </select>
                            <?php endif; ?>
                        </div>

                        <div class="table-responsive rounded-3 border border-secondary-subtle" style="max-height: 400px;">
                            <table class="table table-dark-custom align-middle mb-0" id="tabelaPessoasMesclar">
                                <thead>
                                    <tr>
                                        <th class="ps-3" style="width: 40px;">Incluir</th>
                                        <th style="width: 90px;">Principal</th>
                                        <th>Nome</th>
                                        <th>Filial</th>
                                        <th>Matrícula</th>
                                        <th>Departamento</th>
                                        <th class="text-end pe-3">Registros</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php if (!empty($pessoas_distintas)): ?>
                                        <?php foreach ($pessoas_distintas as $pd):
                                            $nomeAttr = htmlspecialchars($pd['usuario_nome'], ENT_QUOTES);
                                            $temSugestao = !empty($sugestoes_duplicatas[$pd['usuario_nome']]);
                                            $filialPd = $pd['unidade'] ?? '';
                                        ?>
                                            <tr class="linha-pessoa-mesclar<?= $temSugestao ? ' tabela-sugestao-duplicata' : '' ?>" data-nome="<?= mb_strtoupper($nomeAttr, 'UTF-8') ?>" data-filial="<?= htmlspecialchars($filialPd) ?>">
                                                <td class="ps-3">
                                                    <input type="checkbox" class="form-check-input chk-pessoa-mesclar" name="nomes_mesclar[]" value="<?= $nomeAttr ?>" onchange="toggleRadioPrincipal(this)">
                                                </td>
                                                <td>
                                                    <input type="radio" class="form-check-input radio-pessoa-principal" name="nome_principal" value="<?= $nomeAttr ?>" disabled>
                                                </td>
                                                <td class="fw-bold text-white">
                                                    <?= htmlspecialchars($pd['usuario_nome']) ?>
                                                    <?php if ($temSugestao): ?>
                                                        <span class="badge bg-warning text-dark ms-1" title="<?= htmlspecialchars(implode(', ', array_unique($sugestoes_duplicatas[$pd['usuario_nome']]))) ?>">
                                                            <i class="fa-solid fa-triangle-exclamation"></i> possível duplicata
                                                        </span>
                                                    <?php endif; ?>
                                                </td>
                                                <td>
                                                    <?php if ($filialPd !== ''): ?>
                                                        <span class="badge py-1 px-2" style="font-size: 0.65rem; background: <?= $filialPd === 'U2' ? 'rgba(236,72,153,0.15)' : 'rgba(59,130,246,0.15)' ?>; color: <?= $filialPd === 'U2' ? '#f472b6' : '#60a5fa' ?>; border: 1px solid <?= $filialPd === 'U2' ? 'rgba(236,72,153,0.3)' : 'rgba(59,130,246,0.3)' ?>;">
                                                            <?= htmlspecialchars($filialPd) ?>
                                                        </span>
                                                    <?php else: ?>
                                                        <span class="text-secondary">-</span>
                                                    <?php endif; ?>
                                                </td>
                                                <td class="text-secondary"><?= htmlspecialchars($pd['matricula'] ?: '-') ?></td>
                                                <td class="text-secondary small"><?= htmlspecialchars($pd['departamento'] ?: '-') ?></td>
                                                <td class="text-end pe-3 fw-semibold"><?= (int)$pd['qtd_registros'] ?></td>
                                            </tr>
                                        <?php endforeach; ?>
                                    <?php else: ?>
                                        <tr><td colspan="7" class="text-center py-4 text-secondary">Nenhuma pessoa encontrada.</td></tr>
                                    <?php endif; ?>
                                </tbody>
                            </table>
                        </div>
                    </div>
                    <div class="modal-footer border-top border-secondary-subtle py-2">
                        <span id="resumoSelecaoMesclagem" class="text-secondary small me-auto"></span>
                        <button type="button" class="btn btn-secondary btn-sm px-4" data-bs-dismiss="modal">Cancelar</button>
                        <button type="submit" name="btn_mesclar_pessoas" class="btn btn-danger btn-sm px-4 fw-semibold" id="btnConfirmarMesclagem" disabled>
                            <i class="fa-solid fa-code-merge me-1"></i> Mesclar Selecionados
                        </button>
                    </div>
                </form>
            </div>
        </div>
    </div>

    <script>
        function toggleRadioPrincipal(checkbox) {
            const tr = checkbox.closest('tr');
            const radio = tr.querySelector('.radio-pessoa-principal');
            radio.disabled = !checkbox.checked;
            if (!checkbox.checked) radio.checked = false;
            atualizarResumoMesclagem();
        }

        function atualizarResumoMesclagem() {
            const marcados = document.querySelectorAll('.chk-pessoa-mesclar:checked').length;
            const principalEscolhido = document.querySelector('.radio-pessoa-principal:checked');
            const resumo = document.getElementById('resumoSelecaoMesclagem');
            const btn = document.getElementById('btnConfirmarMesclagem');

            if (marcados === 0) {
                resumo.textContent = '';
            } else if (marcados === 1) {
                resumo.textContent = 'Marque mais uma pessoa para mesclar.';
            } else if (!principalEscolhido) {
                resumo.textContent = marcados + ' pessoas marcadas — escolha qual é a principal.';
            } else {
                resumo.textContent = marcados + ' pessoas serão mescladas em "' + principalEscolhido.value + '".';
            }

            btn.disabled = !(marcados >= 2 && principalEscolhido);
        }

        function validarFormMesclagem() {
            const marcados = document.querySelectorAll('.chk-pessoa-mesclar:checked').length;
            const principalEscolhido = document.querySelector('.radio-pessoa-principal:checked');
            if (marcados < 2 || !principalEscolhido) return false;
            return confirm('Confirma mesclar ' + marcados + ' pessoas em "' + principalEscolhido.value + '"? Essa ação reescreve o histórico de acessos.');
        }

        document.addEventListener('DOMContentLoaded', function () {
            document.querySelectorAll('.radio-pessoa-principal').forEach(function (r) {
                r.addEventListener('change', atualizarResumoMesclagem);
            });

            const busca = document.getElementById('buscaPessoasMesclar');
            const filtroFilial = document.getElementById('filtroFilialMesclar');
            function aplicarFiltroPessoasMesclar() {
                const termo = busca ? busca.value.trim().toUpperCase() : '';
                const filial = filtroFilial ? filtroFilial.value : '';
                document.querySelectorAll('#tabelaPessoasMesclar .linha-pessoa-mesclar').forEach(function (tr) {
                    const bateNome = tr.dataset.nome.indexOf(termo) !== -1;
                    const bateFilial = filial === '' || tr.dataset.filial === filial;
                    tr.style.display = (bateNome && bateFilial) ? '' : 'none';
                });
            }
            if (busca) busca.addEventListener('input', aplicarFiltroPessoasMesclar);
            if (filtroFilial) filtroFilial.addEventListener('change', aplicarFiltroPessoasMesclar);

            <?php if (!empty($msg_mesclagem) || !empty($erro_mesclagem)): ?>
            new bootstrap.Modal(document.getElementById('modalMesclarPessoas')).show();
            <?php endif; ?>
        });
    </script>
    <?php endif; ?>

    <!-- MODAL IMPORTAÇÃO DE ARQUIVOS -->
    <div class="modal fade" id="modalImport" tabindex="-1">
        <div class="modal-dialog">
            <div class="modal-content" style="background-color: var(--card-dark); border: 1px solid var(--card-border); color: #fff;">
                <div class="modal-header border-bottom border-secondary-subtle">
                    <h5 class="modal-title fw-bold text-primary">
                        <i class="fa-solid fa-file-import me-2"></i>Importar Arquivo
                    </h5>
                    <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
                </div>

                <form action="index.php" method="POST" enctype="multipart/form-data">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">

                    <div class="modal-body p-4">
                        <?php if (empty($_SESSION['unidade'])): ?>
                        <div class="mb-3">
                            <label class="form-label small fw-semibold text-secondary">Unidade do arquivo</label>
                            <select name="unidade_importacao" class="form-select form-select-dark" required>
                                <option value="">-- Selecione --</option>
                                <option value="U1">Unidade 1 (U1)</option>
                                <option value="U2">Unidade 2 (U2)</option>
                            </select>
                            <div class="form-text text-warning small mt-1">
                                <i class="fa-solid fa-triangle-exclamation me-1"></i>Escolha errado aqui e os acessos entram na unidade errada.
                            </div>
                        </div>
                        <?php endif; ?>
                        <div class="mb-3">
                            <label class="form-label small fw-semibold text-secondary">Selecione o arquivo</label>
                            <input
                                type="file"
                                name="arquivo_importacao"
                                class="form-control form-control-dark"
                                accept=".csv,.xlsx"
                                required
                            >
                        </div>

                        <div class="p-3 rounded-3" style="background: rgba(59,130,246,0.08); border: 1px solid rgba(59,130,246,0.2);">
                            <div class="small fw-semibold text-info mb-2">
                                <i class="fa-solid fa-circle-info me-1"></i>Formatos aceitos
                            </div>
                            <ul class="small text-secondary mb-0 ps-3">
                                <li><strong class="text-white">CSV Intelbras/InControl:</strong> delimitador ponto e vírgula (;).</li>
                                <li><strong class="text-white">XLSX UnlockRecord:</strong> usa as colunas Método de abertura, ID, Usuário, Cartão, Ramal, Status, Info Passagem, Direção, Nr. Porta e Horário.</li>
                            </ul>
                        </div>

                        <div class="p-3 rounded-3 mt-3" style="background: rgba(16,185,129,0.08); border: 1px solid rgba(16,185,129,0.2);">
                            <div class="small fw-semibold text-success mb-1">
                                <i class="fa-solid fa-link me-1"></i>Conciliação automática
                            </div>
                            <div class="small text-secondary">
                                O sistema compara o <strong class="text-white">Usuário</strong> do arquivo com os nomes já cadastrados.
                                Quando encontrar a pessoa, preenche automaticamente os dados que não vierem no XLSX,
                                como <strong class="text-white">matrícula, departamento, credencial e nome consolidado</strong>.
                            </div>
                        </div>
                    </div>

                    <div class="modal-footer border-top border-secondary-subtle py-2">
                        <button type="button" class="btn btn-secondary btn-sm px-3" data-bs-dismiss="modal">Cancelar</button>
                        <button type="submit" class="btn btn-primary btn-sm px-4 fw-bold">
                            <i class="fa-solid fa-upload me-1"></i>Importar
                        </button>
                    </div>
                </form>
            </div>
        </div>
    </div>

    <!-- SCRIPTS -->
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
    <script>
        // Auto-dismiss de alertas após 5s
        setTimeout(() => {
            document.querySelectorAll('.alerta-auto-dismiss').forEach(el => {
                let alert = new bootstrap.Alert(el);
                alert.close();
            });
        }, 5000);

        // Atalhos de datas — um "dia" de refeitório vai das 10:20 de hoje até as 03:00 do dia seguinte
        function setQuickDate(tipo) {
            const pad = (n) => String(n).padStart(2, '0');
            const formatDT = (d, h, m) => `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}T${pad(h)}:${pad(m)}`;

            const hoje = new Date();
            let diaIni = new Date(hoje);
            let diaFim = new Date(hoje);

            if (tipo === 'ontem') {
                // Início: ontem às 10:20 — Fim: hoje às 03:00
                diaIni.setDate(hoje.getDate() - 1);
                diaFim = new Date(hoje);
            } else if (tipo === '7dias') {
                // Início: 6 dias atrás às 10:20 — Fim: hoje às 03:00
                // (ex.: hoje é dia 01 -> pega até dia 01 às 03:00, não avança pro dia 02)
                diaIni.setDate(hoje.getDate() - 6);
                diaFim = new Date(hoje);
            } else if (tipo === 'mes') {
                // Início: dia 1 do mês às 10:20 — Fim: amanhã às 03:00
                diaIni.setDate(1);
                diaFim.setDate(hoje.getDate() + 1);
            } else if (tipo === 'mespassado') {
                // Início: dia 1 do mês passado às 10:20 — Fim: dia 1 deste mês às 03:00
                diaIni = new Date(hoje.getFullYear(), hoje.getMonth() - 1, 1);
                diaFim = new Date(hoje.getFullYear(), hoje.getMonth(), 1);
            }

            document.getElementById('data_inicio').value = formatDT(diaIni, 10, 20);
            document.getElementById('data_fim').value = formatDT(diaFim, 3, 0);
            document.getElementById('filterForm').submit();
        }

        // Botão "Resumo Diário" (no lugar do antigo "Exportar CSV"): escolhe
        // uma data, e abre direto o
        // resumo diário em PDF daquele dia — sem precisar mexer nos filtros
        // da tela nem recarregar a página atual.
        function gerarRelatorioRapidoDia() {
            const dStr = document.getElementById('dataRelatorioRapido').value;
            if (!dStr) { alert('Escolha uma data primeiro.'); return; }

            const pad = (n) => String(n).padStart(2, '0');
            const d = new Date(dStr + 'T00:00:00');
            const dProx = new Date(d);
            dProx.setDate(dProx.getDate() + 1);

            const iniStr = `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}T10:20`;
            const fimStr = `${dProx.getFullYear()}-${pad(dProx.getMonth()+1)}-${pad(dProx.getDate())}T03:00`;

            const params = new URLSearchParams({
                export: 'pdf',
                resumo_diario: '1',
                data_inicio: iniStr,
                data_fim: fimStr,
            });
            window.open('index.php?' + params.toString(), '_blank');
        }

        // Filtro por dia isolado (das 10:20 do dia até 03:00 do dia seguinte)
        function filtrarDiaIsolado(dStr) {
            const pad = (n) => String(n).padStart(2, '0');
            const d = new Date(dStr + 'T00:00:00');
            const dProx = new Date(d);
            dProx.setDate(dProx.getDate() + 1);

            const iniStr = `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}T10:20`;
            const fimStr = `${dProx.getFullYear()}-${pad(dProx.getMonth()+1)}-${pad(dProx.getDate())}T03:00`;

            document.getElementById('data_inicio').value = iniStr;
            document.getElementById('data_fim').value = fimStr;
            document.getElementById('filterForm').submit();
        }

        // Filtros client-side da tabela "Resumo Isolado Dia a Dia"
        // (não recarrega a página — filtra/ordena as linhas já renderizadas)
        function filtrosDiasAtivos() {
            const busca = document.getElementById('filtroDiasData').value.trim();
            const minTotal = document.getElementById('filtroDiasMinTotal').value.trim();
            const soFora = document.getElementById('filtroDiasSoForaHorario').checked;
            return busca !== '' || minTotal !== '' || soFora;
        }

        function filtrarLinhasDias() {
            const tbody = document.getElementById('corpoResumoDias');
            if (!tbody) return;
            const linhas = Array.from(tbody.querySelectorAll('tr[data-data]'));
            if (linhas.length === 0) return;

            const busca = document.getElementById('filtroDiasData').value.trim().toLowerCase();
            const minTotalRaw = document.getElementById('filtroDiasMinTotal').value;
            const temMinTotal = minTotalRaw !== '';
            const minTotal = parseFloat(minTotalRaw) || 0;
            const soFora = document.getElementById('filtroDiasSoForaHorario').checked;
            const campoOrdenar = document.getElementById('filtroDiasOrdenar').value;
            const ordem = document.getElementById('filtroDiasOrdem').value;
            const filtroAtivo = filtrosDiasAtivos();

            // Ordena as linhas conforme selecionado
            linhas.sort((a, b) => {
                let va = a.dataset[campoOrdenar];
                let vb = b.dataset[campoOrdenar];
                if (campoOrdenar === 'data') {
                    va = new Date(va).getTime();
                    vb = new Date(vb).getTime();
                } else {
                    va = parseFloat(va) || 0;
                    vb = parseFloat(vb) || 0;
                }
                if (va < vb) return ordem === 'asc' ? -1 : 1;
                if (va > vb) return ordem === 'asc' ? 1 : -1;
                return 0;
            });
            linhas.forEach(tr => tbody.appendChild(tr));

            let visiveis = 0;
            linhas.forEach((tr, idx) => {
                let ok = true;
                if (busca !== '') {
                    const dataFmt = (tr.dataset.dataFmt || '').toLowerCase();
                    const dataIso = (tr.dataset.data || '').toLowerCase();
                    ok = dataFmt.includes(busca) || dataIso.includes(busca);
                }
                if (ok && temMinTotal) {
                    ok = (parseFloat(tr.dataset.total) || 0) >= minTotal;
                }
                if (ok && soFora) {
                    ok = (parseFloat(tr.dataset.fora) || 0) > 0;
                }

                if (!ok) {
                    tr.classList.add('d-none');
                    tr.classList.remove('dia-extra');
                    return;
                }

                visiveis++;
                if (filtroAtivo) {
                    // Com filtro ativo, mostra tudo que casar (ignora a paginação de 8 linhas)
                    tr.classList.remove('d-none', 'dia-extra');
                } else {
                    // Sem filtro, restaura o comportamento padrão (8 primeiras visíveis)
                    tr.classList.remove('d-none');
                    tr.classList.toggle('dia-extra', idx >= 8);
                    tr.classList.toggle('d-none', idx >= 8);
                }
            });

            const btnToggle = document.getElementById('btnToggleDias');
            if (btnToggle) {
                btnToggle.classList.toggle('d-none', filtroAtivo);
                if (!filtroAtivo) {
                    const icon = document.getElementById('iconToggleDias');
                    const txt = document.getElementById('txtToggleDias');
                    if (icon && txt) {
                        icon.classList.remove('fa-chevron-up');
                        icon.classList.add('fa-chevron-down');
                        txt.textContent = 'Expandir Todos';
                    }
                }
            }

            const badge = document.getElementById('badgeContagemDias');
            if (badge) {
                badge.textContent = visiveis + (visiveis === 1 ? ' dia analisado' : ' dias analisados') + (filtroAtivo ? ' (filtrado)' : '');
            }

            const msgVazio = document.getElementById('msgSemResultadoDias');
            if (msgVazio) msgVazio.classList.toggle('d-none', visiveis > 0);
        }

        function limparFiltrosDias() {
            document.getElementById('filtroDiasData').value = '';
            document.getElementById('filtroDiasMinTotal').value = '';
            document.getElementById('filtroDiasSoForaHorario').checked = false;
            document.getElementById('filtroDiasOrdenar').value = 'data';
            document.getElementById('filtroDiasOrdem').value = 'desc';
            filtrarLinhasDias();
        }

        // Expandir / recolher a tabela de resumo diário
        function toggleResumoDias() {
            const linhas = document.querySelectorAll('#corpoResumoDias .dia-extra');
            const icon = document.getElementById('iconToggleDias');
            const txt = document.getElementById('txtToggleDias');
            const expandido = linhas.length > 0 && !linhas[0].classList.contains('d-none');

            linhas.forEach(tr => tr.classList.toggle('d-none'));

            if (expandido) {
                icon.classList.remove('fa-chevron-up');
                icon.classList.add('fa-chevron-down');
                txt.textContent = 'Expandir Todos';
            } else {
                icon.classList.remove('fa-chevron-down');
                icon.classList.add('fa-chevron-up');
                txt.textContent = 'Recolher';
            }
        }

        // Sincronização via AJAX (com suporte a cancelamento)
        let syncController = null; // AbortController da sincronização em andamento
        let syncTextoOriginal = null;

        function alternarBotoesSync(sincronizando) {
            const btn = document.getElementById('btnSyncIncontrol');
            const btnCancelar = document.getElementById('btnCancelarSync');
            if (btn) btn.disabled = sincronizando;
            if (btnCancelar) btnCancelar.classList.toggle('d-none', !sincronizando);
        }

        async function executarSincronizacao(unidades) {
            const btn = document.getElementById('btnSyncIncontrol');
            const icon = document.getElementById('iconSync');
            syncTextoOriginal = btn.innerHTML;

            icon.classList.add('fa-spin');
            btn.innerHTML = '<i class="fa-solid fa-rotate fa-spin me-1"></i> Sincronizando...';
            alternarBotoesSync(true);

            syncController = new AbortController();

            try {
                const resp = await fetch('ajax_sincronizar.php', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                    body: new URLSearchParams({
                        csrf_token: '<?= htmlspecialchars($_SESSION['csrf_token'] ?? '') ?>',
                        unidades: unidades || ''
                    }),
                    signal: syncController.signal
                });

                let data;
                try {
                    data = await resp.json();
                } catch (e) {
                    throw new Error('Resposta inválida do servidor (HTTP ' + resp.status + ').');
                }

                exibirAlertaSync(!!data.sucesso, data.mensagem || 'Sincronização finalizada.', data.log || []);

                if (data.sucesso) {
                    setTimeout(() => location.reload(), 1800);
                } else {
                    btn.innerHTML = syncTextoOriginal;
                    alternarBotoesSync(false);
                }
            } catch (err) {
                if (err.name === 'AbortError') {
                    exibirAlertaSync(false, 'Sincronização cancelada pelo usuário.', []);
                } else {
                    exibirAlertaSync(false, 'Erro ao tentar sincronizar: ' + err.message, []);
                }
                btn.innerHTML = syncTextoOriginal;
                alternarBotoesSync(false);
            } finally {
                syncController = null;
            }
        }

        // Cancela a sincronização em andamento (fecha a requisição no navegador)
        function cancelarSincronizacao() {
            if (syncController) {
                syncController.abort();
            }
        }

        function exibirAlertaSync(sucesso, mensagem, log) {
            const container = document.querySelector('.container-fluid');
            if (!container) { alert(mensagem); return; }

            const div = document.createElement('div');
            div.className = 'alert ' + (sucesso ? 'alert-success' : 'alert-danger') +
                ' alert-dismissible fade show border-0 text-white shadow-sm mb-4';
            div.style.cssText = sucesso
                ? 'background-color: rgba(16, 185, 129, 0.2); border-left: 4px solid #10b981 !important;'
                : 'background-color: rgba(239, 68, 68, 0.2); border-left: 4px solid #ef4444 !important;';

            const logHtml = (log && log.length)
                ? '<div class="small mt-1 opacity-75" style="white-space:pre-line;">' +
                  log.map(l => String(l).replace(/</g, '&lt;')).join('\n') + '</div>'
                : '';

            div.innerHTML = '<i class="fa-solid ' + (sucesso ? 'fa-circle-check' : 'fa-triangle-exclamation') +
                ' me-2"></i> ' + mensagem + logHtml +
                '<button type="button" class="btn-close btn-close-white" data-bs-dismiss="alert"></button>';

            container.prepend(div);
        }

        // Modal Detalhes do Acesso
        // Escapa texto antes de inserir via innerHTML (evita XSS com dados vindos do banco)
        function escaparHtml(txt) {
            const div = document.createElement('div');
            div.textContent = txt ?? '';
            return div.innerHTML;
        }

        function abrirModalDetalhesAcesso(reg, acessosDia, isIsento) {
            document.getElementById('mNomeUsuario').textContent = reg.usuario_nome;
            document.getElementById('mSubTitulo').textContent = `Matrícula: ${reg.matricula || '-'} • Depto: ${reg.departamento || 'Não Informado'}`;
            
            const initials = reg.usuario_nome.split(' ').map(n => n[0]).join('').substring(0, 2).toUpperCase();
            document.getElementById('mAvatar').textContent = initials;
            
            document.getElementById('mDataHora').textContent = reg.data_hora;
            document.getElementById('mHorarioSaida').textContent = reg.horario_saida && reg.horario_saida !== '--' ? reg.horario_saida : 'Não registrada';
            document.getElementById('mTipoCredencial').textContent = reg.credencial_tipo || 'Facial';
            document.getElementById('mPontoAcesso').textContent = reg.ponto_acesso || reg.dispositivo;

            const inputQuick = document.getElementById('mInputQuickNome');
            if (inputQuick) inputQuick.value = reg.usuario_nome;

            const dObj = new Date(reg.data_hora);
            document.getElementById('mDataExtenso').textContent = dObj.toLocaleDateString('pt-BR');

            const tbody = document.getElementById('mLinhaTempoCorpo');
            tbody.innerHTML = '';

            // Mostra só ENTRADAS na linha do tempo — as saídas já aparecem na
            // coluna "Saída" da entrada correspondente (item.horario_saida é
            // null quando o registro em si É uma saída, ver PHP acima).
            const apenasEntradas = (acessosDia || []).filter(item => item.horario_saida !== null);

            if (apenasEntradas.length > 0) {
                apenasEntradas.forEach((item, idx) => {
                    const tr = document.createElement('tr');
                    const saidaTxt = item.horario_saida && item.horario_saida !== '--' ? escaparHtml(item.horario_saida) : '--';
                    tr.innerHTML = `
                        <td class="ps-3 fw-bold text-secondary">${idx + 1}º</td>
                        <td class="text-white">${escaparHtml(item.ponto_acesso || item.dispositivo)}</td>
                        <td class="fw-semibold text-primary">${escaparHtml(item.data_hora.split(' ')[1])}</td>
                        <td class="fw-semibold" style="color:#f87171;">${saidaTxt}</td>
                        <td><span class="badge bg-secondary">${escaparHtml(item.credencial_tipo || 'Facial')}</span></td>
                        <td class="text-secondary small">${escaparHtml(item.dispositivo)}</td>
                    `;
                    tbody.appendChild(tr);
                });
            } else {
                tbody.innerHTML = `<tr><td colspan="6" class="text-center py-3 text-secondary">Sem mais acessos registrados neste dia.</td></tr>`;
            }

            const modal = new bootstrap.Modal(document.getElementById('modalDetalhesAcesso'));
            modal.show();
        }

        // Charts
        const picosData = <?= json_encode($picos_chart_24h) ?>;
        const deptosData = <?= json_encode($deptos_chart) ?>;

        // Gráfico Picos 24h
        const ctxPicos = document.getElementById('chartPicos24h')?.getContext('2d');
        if (ctxPicos) {
            new Chart(ctxPicos, {
                type: 'bar',
                data: {
                    labels: picosData.map(p => p.hora),
                    datasets: [{
                        label: 'Acessos',
                        data: picosData.map(p => p.qtd),
                        backgroundColor: '#3b82f6',
                        borderRadius: 4
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        x: { grid: { display: false }, ticks: { color: '#94a3b8', font: { size: 10 } } },
                        y: { grid: { color: '#1f293d' }, ticks: { color: '#94a3b8' } }
                    },
                    onClick: (e, elements) => {
                        if (elements.length > 0) {
                            const idx = elements[0].index;
                            const horaSel = picosData[idx].hora_int;
                            window.location.href = `index.php?<?= getQueryString(['hora' => '']) ?>&hora=` + horaSel;
                        }
                    }
                }
            });
        }

        // Gráfico Deptos
        const ctxDeptos = document.getElementById('chartDeptos')?.getContext('2d');
        if (ctxDeptos) {
            new Chart(ctxDeptos, {
                type: 'doughnut',
                data: {
                    labels: deptosData.map(d => d.departamento),
                    datasets: [{
                        data: deptosData.map(d => d.qtd),
                        backgroundColor: ['#3b82f6', '#10b981', '#f59e0b', '#ec4899', '#8b5cf6', '#64748b']
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { position: 'bottom', labels: { color: '#94a3b8', font: { size: 10 } } }
                    }
                }
            });
        }
    </script>
</body>
</html>