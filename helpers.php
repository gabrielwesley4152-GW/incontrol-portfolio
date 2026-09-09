<?php
/**
 * FUNÇÕES COMPARTILHADAS — usadas por index.php, ajax_sincronizar.php e
 * receber_evento_facial.php. Antes, cada arquivo tinha sua própria cópia
 * dessas funções (às vezes ligeiramente diferentes), o que já causou bug
 * real: a correção de fuso horário só tinha sido aplicada em um dos três
 * arquivos, e ninguém percebeu até dar problema em produção.
 */

declare(strict_types=1);

/**
 * Garante que texto vindo de CSV/XLSX/equipamento esteja em UTF-8 válido
 * antes de ser enviado ao MySQL. Alguns arquivos vêm em Windows-1252 ou
 * ISO-8859-1, e o byte errado provoca erro SQLSTATE[HY000] 1366 numa
 * conexão utf8mb4.
 */
function garantirUtf8($valor) {
    if ($valor === null) return null;
    $valor = (string)$valor;
    if ($valor === '') return '';
    if (function_exists('mb_check_encoding') && mb_check_encoding($valor, 'UTF-8')) return $valor;
    if (function_exists('mb_convert_encoding')) {
        $convertido = @mb_convert_encoding($valor, 'UTF-8', 'Windows-1252');
        if ($convertido !== false) return $convertido;
        $convertido = @mb_convert_encoding($valor, 'UTF-8', 'ISO-8859-1');
        if ($convertido !== false) return $convertido;
    }
    if (function_exists('iconv')) {
        $convertido = @iconv('Windows-1252', 'UTF-8//IGNORE', $valor);
        if ($convertido !== false) return $convertido;
        $convertido = @iconv('ISO-8859-1', 'UTF-8//IGNORE', $valor);
        if ($convertido !== false) return $convertido;
    }
    return $valor;
}

/**
 * Normaliza nome pra comparação (remove acento/caixa/espaços duplicados) —
 * permite casar "SAMEKY" com "SÄMEKY", "José" com "JOSE", etc.
 */
function normalizarNomeComparacao($nome) {
    $nome = trim((string)$nome);
    if ($nome === '') return '';
    if (function_exists('iconv')) {
        $conv = @iconv('UTF-8', 'ASCII//TRANSLIT//IGNORE', $nome);
        if ($conv !== false) $nome = $conv;
    }
    $nome = mb_strtoupper($nome, 'UTF-8');
    $nome = preg_replace('/[^A-Z0-9]+/u', ' ', $nome);
    return trim(preg_replace('/\s+/', ' ', $nome));
}

/**
 * Igual a normalizarNomeComparacao, mas retorna o nome ainda com acentos e
 * caixa alta (usado onde precisa exibir o nome, não só comparar).
 */
function normalizarNomePessoa($nome) {
    $n = trim(preg_replace('/\s+/', ' ', (string)$nome));
    $n = mb_strtoupper($n, 'UTF-8');
    $de   = ['Á','À','Ã','Â','Ä','É','È','Ê','Ë','Í','Ì','Î','Ï','Ó','Ò','Õ','Ô','Ö','Ú','Ù','Û','Ü','Ç','Ñ','Ý'];
    $para = ['A','A','A','A','A','E','E','E','E','I','I','I','I','O','O','O','O','O','U','U','U','U','C','N','Y'];
    return str_replace($de, $para, $n);
}

/**
 * Verifica se é cartão corporativo/refeitório/visitante (usado por muitas
 * pessoas diferentes sob o mesmo "nome" — precisa de tratamento especial em
 * vários pontos: debounce, reentrada, regra da janta).
 */
function isCartaoCorporativo($nome) {
    $n = mb_strtoupper((string)$nome, 'UTF-8');
    return (
        strpos($n, 'CORPORATIVO') !== false ||
        strpos($n, 'CARTAO') !== false ||
        strpos($n, 'CARTÃO') !== false ||
        strpos($n, 'VISITANTE') !== false
    );
}

/**
 * Verifica se o registro é de saída (REFEITORIO-SAIDA), olhando tanto o
 * ponto de acesso quanto o nome do dispositivo.
 */
function isRegistroSaida($ponto_acesso, $dispositivo) {
    $pa = mb_strtoupper((string)$ponto_acesso, 'UTF-8');
    $disp = mb_strtoupper((string)$dispositivo, 'UTF-8');
    return (
        strpos($pa, 'SAIDA') !== false || strpos($pa, 'SAÍDA') !== false ||
        strpos($disp, 'SAIDA') !== false || strpos($disp, 'SAÍDA') !== false ||
        strpos($disp, 'REFEITORIO-SAIDA') !== false || strpos($pa, 'REFEITORIO-SAIDA') !== false
    );
}

/**
 * O equipamento manda UTC/CreateTime em UTC de verdade (confirmado ao vivo:
 * evento às 13:52 UTC bateu 10:52 no horário local). Sem essa conversão, o
 * horário gravado e o filtro de janela de refeição ficam errados por causa
 * do fuso (Brasil = UTC-3, sem horário de verão).
 */
function converterTimestampUtcParaLocal(int $timestampUtc): string {
    $dt = new DateTime('@' . $timestampUtc);
    $dt->setTimezone(new DateTimeZone('America/Sao_Paulo'));
    return $dt->format('Y-m-d H:i:s');
}

/**
 * Só é uma batida de refeição de verdade se cair dentro do almoço, janta ou
 * ceia. Batidas de manhã cedo (ex.: 07h, 08h) não são refeição.
 */
function dentroDeJanelaRefeicaoValida(int $timestampUtc): bool {
    $t = substr(converterTimestampUtcParaLocal($timestampUtc), 11, 8); // só o "H:i:s"
    if ($t >= '10:20:00' && $t <= '14:30:00') return true; // Almoço
    if ($t >= '18:00:00' && $t <= '20:00:00') return true; // Janta
    if ($t >= '22:30:00' || $t <= '02:00:00') return true; // Ceia
    return false;
}

/**
 * Mapa nome-normalizado -> último cadastro conhecido (matrícula/departamento),
 * pra herdar esses dados quando o equipamento não os informar. Filtra por
 * unidade: Unidade 1 e Unidade 2 podem ter matrículas coincidindo entre pessoas diferentes.
 */
function montarMapaUsuariosExistentesLocal(PDO $pdo, string $unidade): array {
    $mapa = [];
    $stmt = $pdo->prepare("
        SELECT usuario_nome, matricula, departamento, credencial_tipo
        FROM acessos_refeitorio
        WHERE usuario_nome IS NOT NULL AND usuario_nome <> '' AND unidade = :unidade
        ORDER BY data_hora DESC, id DESC
    ");
    $stmt->execute([':unidade' => $unidade]);
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $chave = normalizarNomeComparacao($row['usuario_nome']);
        if ($chave === '' || isset($mapa[$chave])) continue;
        $mapa[$chave] = [
            'nome' => $row['usuario_nome'],
            'matricula' => $row['matricula'] ?? '',
            'departamento' => $row['departamento'] ?? '',
            'credencial_tipo' => $row['credencial_tipo'] ?? '',
        ];
    }
    return $mapa;
}

/**
 * Alguém pode já ter mesclado essa pessoa manualmente na tela "Duplicados"
 * do index.php — mas o cadastro dela DENTRO do equipamento facial continua
 * com o nome antigo, então toda nova batida reconhecida chega com o
 * `CardName` de antes da mesclagem. Sem isso, cada nova passagem desfaria a
 * mesclagem sozinha. Aqui resolve o nome que o dispositivo mandou pro nome
 * definitivo já escolhido, usando o histórico de mesclagens.
 */
function resolverAliasMesclagem(PDO $pdo): array {
    $mapa = [];
    try {
        $stmt = $pdo->query("
            SELECT nome_principal, matricula_final, departamento_final, nomes_mesclados
            FROM pessoas_mescladas_log
            ORDER BY criado_em ASC
        ");
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $alvo = [
                'nome' => $row['nome_principal'],
                'matricula' => $row['matricula_final'],
                'departamento' => $row['departamento_final'],
            ];
            foreach (explode(' | ', (string)$row['nomes_mesclados']) as $nomeAntigo) {
                $chave = normalizarNomeComparacao($nomeAntigo);
                if ($chave !== '') $mapa[$chave] = $alvo; // mesclagem mais recente prevalece
            }
        }
    } catch (Throwable $e) {
        // Tabela pode não existir ainda numa instalação nova — segue sem alias.
    }
    return $mapa;
}

/**
 * Chave de agrupamento por pessoa (matrícula quando existir, senão nome
 * normalizado). Não resolve casos em que a mesma pessoa aparece com
 * matrícula E nome totalmente diferentes — isso exige mesclagem manual.
 */
function chaveAgrupamentoPessoa($reg) {
    $mat = trim((string)($reg['matricula'] ?? ''));
    if ($mat !== '' && $mat !== '-') {
        return 'MAT_' . $mat;
    }
    return 'NOME_' . normalizarNomePessoa($reg['usuario_nome'] ?? '');
}
