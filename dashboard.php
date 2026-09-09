<?php
/**
 * Protótipo de dashboard alternativo. Reaproveita a conexão e a sessão
 * do restante do sistema — exige login, igual às demais telas.
 */
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}
if (!isset($_SESSION['logged_in']) || $_SESSION['logged_in'] !== true) {
    header("Location: index.php");
    exit;
}

require_once __DIR__ . '/config.php';

try {
    $pdo = conectarBanco();
} catch (\PDOException $e) {
    error_log("Erro de conexão em dashboard.php: " . $e->getMessage());
    die("Erro ao conectar ao banco de dados. Tente novamente mais tarde.");
}

// Filtros
$data_inicio  = $_GET['data_inicio'] ?? date('Y-m-01');
$data_fim     = $_GET['data_fim'] ?? date('Y-m-d');
$departamento = $_GET['departamento'] ?? '';
$usuario      = $_GET['usuario'] ?? '';
// Por padrão (1), remove as reentradas da conta principal
$desconsiderar_reentradas = $_GET['desconsiderar_reentradas'] ?? '1'; 

// Condições base
$conditions = ["DATE(a.data_hora) BETWEEN :data_inicio AND :data_fim"];
$params = [
    ':data_inicio' => $data_inicio,
    ':data_fim'    => $data_fim,
];

if (!empty($departamento)) {
    $conditions[] = "a.departamento = :departamento";
    $params[':departamento'] = $departamento;
}

if (!empty($usuario)) {
    $conditions[] = "a.usuario_nome LIKE :usuario";
    $params[':usuario'] = '%' . $usuario . '%';
}

$where = "WHERE " . implode(" AND ", $conditions);

// -------------------------------------------------------------
// FILTRAGEM DE REENTRADAS (Apenas a 1ª Entrada de cada Pessoa por Dia)
// -------------------------------------------------------------
$join_primeiro_acesso = "";
if ($desconsiderar_reentradas == '1') {
    $join_primeiro_acesso = "
        INNER JOIN (
            SELECT MIN(id) AS first_id 
            FROM acessos_refeitorio a 
            $where 
            GROUP BY usuario_nome, DATE(data_hora)
        ) fa ON a.id = fa.first_id
    ";
}

// 1. Total Bruto de Catracadas/Acessos (Incluindo Reentradas)
$stmt_bruto = $pdo->prepare("SELECT COUNT(*) FROM acessos_refeitorio a $where");
$stmt_bruto->execute($params);
$total_bruto = $stmt_bruto->fetchColumn();

// 2. Total de Refeições Válidas (1 por pessoa por dia)
$stmt_validas = $pdo->prepare("
    SELECT COUNT(DISTINCT usuario_nome, DATE(data_hora)) 
    FROM acessos_refeitorio a 
    $where
");
$stmt_validas->execute($params);
$total_refeicoes_validas = $stmt_validas->fetchColumn();

// 3. Reentradas Descartadas da Conta
$reentradas_descartadas = $total_bruto - $total_refeicoes_validas;

// 4. Usuários Únicos
$stmt_users = $pdo->prepare("SELECT COUNT(DISTINCT a.usuario_nome) FROM acessos_refeitorio a $where");
$stmt_users->execute($params);
$total_usuarios_unicos = $stmt_users->fetchColumn();

// 5. Dias Ativos no Período
$stmt_dias = $pdo->prepare("SELECT COUNT(DISTINCT DATE(a.data_hora)) FROM acessos_refeitorio a $where");
$stmt_dias->execute($params);
$dias_distintos = $stmt_dias->fetchColumn() ?: 1;

// Valor exibido como oficial (Filtrado ou Bruto dependendo da chave)
$total_exibido = ($desconsiderar_reentradas == '1') ? $total_refeicoes_validas : $total_bruto;
$media_diaria  = round($total_exibido / $dias_distintos, 1);

// 6. Dados dos Gráficos (Aplicando o filtro de 1º acesso se ativado)
$sql_picos = "
    SELECT HOUR(a.data_hora) AS hora, COUNT(*) AS quantidade 
    FROM acessos_refeitorio a 
    $join_primeiro_acesso
    $where 
    GROUP BY HOUR(a.data_hora) 
    ORDER BY hora ASC
";
$stmt_picos = $pdo->prepare($sql_picos);
$stmt_picos->execute($params);
$dados_picos = $stmt_picos->fetchAll();

$sql_dept = "
    SELECT a.departamento, COUNT(*) AS quantidade 
    FROM acessos_refeitorio a 
    $join_primeiro_acesso
    $where 
    GROUP BY a.departamento 
    ORDER BY quantidade DESC
";
$stmt_dept = $pdo->prepare($sql_dept);
$stmt_dept->execute($params);
$dados_dept = $stmt_dept->fetchAll();

// 7. Lista de Registros Tabela
$sql_tabela = "
    SELECT a.* 
    FROM acessos_refeitorio a 
    $join_primeiro_acesso
    $where 
    ORDER BY a.data_hora DESC 
    LIMIT 100
";
$stmt_tabela = $pdo->prepare($sql_tabela);
$stmt_tabela->execute($params);
$registros = $stmt_tabela->fetchAll();

// Lista de Departamentos para o select
$stmt_lista_dept = $pdo->query("SELECT DISTINCT departamento FROM acessos_refeitorio WHERE departamento IS NOT NULL AND departamento != '' ORDER BY departamento ASC");
$lista_departamentos = $stmt_lista_dept->fetchAll(PDO::FETCH_COLUMN);
?>

<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dashboard do Refeitório</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body { background-color: #f8f9fa; }
        .card-metric { border-left: 4px solid #0d6efd; }
        .card-warning-metric { border-left: 4px solid #ffc107; }
    </style>
</head>
<body>
<div class="container my-4">
    <h2 class="mb-4">Métricas do Refeitório</h2>

    <!-- Filtros -->
    <div class="card mb-4 shadow-sm">
        <div class="card-body">
            <form method="GET" class="row g-3 align-items-end">
                <div class="col-md-3">
                    <label class="form-label font-weight-bold">Data Início</label>
                    <input type="date" name="data_inicio" class="form-control" value="<?= htmlspecialchars($data_inicio) ?>">
                </div>
                <div class="col-md-3">
                    <label class="form-label font-weight-bold">Data Fim</label>
                    <input type="date" name="data_fim" class="form-control" value="<?= htmlspecialchars($data_fim) ?>">
                </div>
                <div class="col-md-2">
                    <label class="form-label font-weight-bold">Departamento</label>
                    <select name="departamento" class="form-select">
                        <option value="">Todos</option>
                        <?php foreach ($lista_departamentos as $dept): ?>
                            <option value="<?= htmlspecialchars($dept) ?>" <?= $departamento === $dept ? 'selected' : '' ?>>
                                <?= htmlspecialchars($dept) ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-2">
                    <label class="form-label font-weight-bold">Reentradas</label>
                    <select name="desconsiderar_reentradas" class="form-select">
                        <option value="1" <?= $desconsiderar_reentradas == '1' ? 'selected' : '' ?>>Remover (1 p/ dia)</option>
                        <option value="0" <?= $desconsiderar_reentradas == '0' ? 'selected' : '' ?>>Incluir Todas</option>
                    </select>
                </div>
                <div class="col-md-2">
                    <button type="submit" class="btn btn-primary w-100">Filtrar</button>
                </div>
            </form>
        </div>
    </div>

    <!-- Cards de Métricas -->
    <div class="row g-3 mb-4">
        <div class="col-md-3">
            <div class="card card-metric shadow-sm">
                <div class="card-body">
                    <h6 class="card-subtitle text-muted">Total de Refeições Servidas</h6>
                    <h3 class="card-title text-primary my-1"><?= number_format($total_exibido, 0, ',', '.') ?></h3>
                    <small class="text-muted"><?= $desconsiderar_reentradas == '1' ? 'Apenas 1 por pessoa/dia' : 'Todas as entradas' ?></small>
                </div>
            </div>
        </div>
        <div class="col-md-3">
            <div class="card card-warning-metric shadow-sm">
                <div class="card-body">
                    <h6 class="card-subtitle text-muted">Reentradas Ignoradas</h6>
                    <h3 class="card-title text-warning my-1"><?= number_format($reentradas_descartadas, 0, ',', '.') ?></h3>
                    <small class="text-muted">Retiradas do cálculo</small>
                </div>
            </div>
        </div>
        <div class="col-md-3">
            <div class="card card-metric shadow-sm">
                <div class="card-body">
                    <h6 class="card-subtitle text-muted">Pessoas Atendidas</h6>
                    <h3 class="card-title text-success my-1"><?= number_format($total_usuarios_unicos, 0, ',', '.') ?></h3>
                    <small class="text-muted">Usuários distintos</small>
                </div>
            </div>
        </div>
        <div class="col-md-3">
            <div class="card card-metric shadow-sm">
                <div class="card-body">
                    <h6 class="card-subtitle text-muted">Média Refeições / Dia</h6>
                    <h3 class="card-title text-info my-1"><?= number_format($media_diaria, 1, ',', '.') ?></h3>
                    <small class="text-muted">Em <?= $dias_distintos ?> dias operacionais</small>
                </div>
            </div>
        </div>
    </div>

    <!-- Gráficos -->
    <div class="row g-3 mb-4">
        <div class="col-md-6">
            <div class="card shadow-sm h-100">
                <div class="card-body">
                    <h5 class="card-title">Distribuição por Horário</h5>
                    <canvas id="chartPicos"></canvas>
                </div>
            </div>
        </div>
        <div class="col-md-6">
            <div class="card shadow-sm h-100">
                <div class="card-body">
                    <h5 class="card-title">Refeições por Departamento</h5>
                    <canvas id="chartDept"></canvas>
                </div>
            </div>
        </div>
    </div>

    <!-- Tabela -->
    <div class="card shadow-sm">
        <div class="card-header bg-white">
            <h5 class="card-title m-0">Registros <?= $desconsiderar_reentradas == '1' ? '(Primeiros Acessos do Dia)' : '(Todos)' ?></h5>
        </div>
        <div class="card-body p-0">
            <div class="table-responsive">
                <table class="table table-hover mb-0">
                    <thead class="table-light">
                        <tr>
                            <th>Data / Hora</th>
                            <th>Usuário</th>
                            <th>Departamento</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php if (empty($registros)): ?>
                            <tr><td colspan="3" class="text-center py-3 text-muted">Nenhum registro encontrado.</td></tr>
                        <?php else: ?>
                            <?php foreach ($registros as $row): ?>
                                <tr>
                                    <td><?= date('d/m/Y H:i:s', strtotime($row['data_hora'])) ?></td>
                                    <td><?= htmlspecialchars($row['usuario_nome']) ?></td>
                                    <td><?= htmlspecialchars($row['departamento'] ?? 'N/A') ?></td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<script>
const picosData = <?= json_encode($dados_picos) ?>;
const deptData  = <?= json_encode($dados_dept) ?>;

new Chart(document.getElementById('chartPicos'), {
    type: 'bar',
    data: {
        labels: picosData.map(d => d.hora + 'h'),
        datasets: [{
            label: 'Refeições',
            data: picosData.map(d => d.quantidade),
            backgroundColor: '#0d6efd'
        }]
    },
    options: { responsive: true, scales: { y: { beginAtZero: true } } }
});

new Chart(document.getElementById('chartDept'), {
    type: 'pie',
    data: {
        labels: deptData.map(d => d.departamento || 'Não Informado'),
        datasets: [{
            data: deptData.map(d => d.quantidade),
            backgroundColor: ['#0d6efd', '#198754', '#ffc107', '#dc3545', '#0dcaf0', '#6c757d']
        }]
    },
    options: { responsive: true }
});
</script>
</body>
</html>