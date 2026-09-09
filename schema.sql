-- Estrutura do banco de dados do Dashboard de Controle de Acesso e Refeitório.
-- Estas tabelas são criadas automaticamente pela própria aplicação
-- (CREATE TABLE IF NOT EXISTS em index.php) na primeira execução — este
-- arquivo existe apenas como referência/documentação.

CREATE TABLE IF NOT EXISTS `acessos_refeitorio` (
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS `reentrada_excecoes` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `usuario_nome` VARCHAR(255) NOT NULL UNIQUE,
    `tipo_isencao` VARCHAR(50) DEFAULT 'total',
    `motivo` VARCHAR(255) DEFAULT 'Isenção Autorizada',
    `criado_em` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS `log_auditoria` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `usuario` VARCHAR(100) NOT NULL,
    `acao` VARCHAR(150) NOT NULL,
    `detalhes` TEXT,
    `ip` VARCHAR(45) DEFAULT NULL,
    `criado_em` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_criado_em` (`criado_em`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Histórico de cada mesclagem de pessoas duplicadas (reconhecimento facial
-- às vezes grava a mesma pessoa sob nomes ligeiramente diferentes).
CREATE TABLE IF NOT EXISTS `pessoas_mescladas_log` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `executado_por` VARCHAR(100) NOT NULL,
    `nome_principal` VARCHAR(255) NOT NULL,
    `matricula_final` VARCHAR(50) DEFAULT NULL,
    `departamento_final` VARCHAR(100) DEFAULT NULL,
    `nomes_mesclados` TEXT NOT NULL,
    `registros_afetados` INT DEFAULT 0,
    `criado_em` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Usada apenas pelo fluxo legado (sync.php) — não é criada automaticamente
-- pela aplicação; crie manualmente apenas se for usar esse script.
CREATE TABLE IF NOT EXISTS `acessos_filtrados` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `id_evento_original` INT NOT NULL,
    `usuario_nome` VARCHAR(255) NOT NULL,
    `dispositivo_nome` VARCHAR(150) DEFAULT NULL,
    `data_hora` DATETIME NOT NULL,
    UNIQUE KEY `idx_evento_original` (`id_evento_original`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
