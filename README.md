# Dashboard de Controle de Acesso e Refeitório

Sistema de gestão de acessos corporativos integrado a dispositivos de reconhecimento facial, com painel administrativo, sincronização automática multi-unidade, importação de planilhas de equipamentos de terceiros e relatórios operacionais.

> Este projeto foi originalmente desenvolvido como trabalho freelance para uma empresa real, integrando equipamentos de controle de acesso por reconhecimento facial ao refeitório corporativo. Nomes, unidades, credenciais, endereços IP internos e a base de dados real de produção foram removidos/generalizados nesta versão pública.

![Diagrama: leituras de faciais e catracas de várias unidades até o painel de refeições](docs/diagrama.svg)

## O problema

Com faciais e catracas de fabricantes diferentes em várias unidades, cada equipamento guardava as leituras no próprio formato. Contar as refeições de cada turno exigia juntar exportações à mão, e a mesma pessoa podia ser contada duas vezes (leitura repetida ou cadastro duplicado no facial).

## Funcionalidades

- Recepção de eventos de acesso em tempo real via *webhook* dos dispositivos faciais (protocolo Intelbras).
- Importação manual de arquivos CSV/XLSX exportados por catracas e leitores de terceiros.
- Sincronização remota multi-unidade (HTTP + CSV) para unidades sem conexão direta.
- Deduplicação inteligente de leituras repetidas (debounce configurável por tipo de evento).
- Cálculo de refeições por turno (almoço/janta/ceia), com regras de reentrada e isenções configuráveis por pessoa.
- Ferramenta de mesclagem de cadastros duplicados (quando o reconhecimento facial grava a mesma pessoa sob nomes diferentes).
- Painel com métricas, gráficos e exportação de relatórios.
- Controle de acesso por papel (`admin` / `operador`) e por unidade.
- CSRF em todas as ações de escrita, rate limit de login, timeout de sessão por inatividade, cookies seguros, trilha de auditoria.

## Requisitos

- PHP 8.1+ com extensões `pdo_mysql`, `zip`, `SimpleXML`
- MySQL/MariaDB
- (Opcional) PostgreSQL, se for integrar com o banco nativo do sistema de controle de acesso
- (Opcional) Python 3 com `mysql-connector-python`, para o sincronizador contínuo
- (Opcional) PowerShell + Microsoft Edge, para a automação de exportação de logs do painel do fabricante

## Instalação

```bash
cp .env.example .env
```

Edite o `.env` com suas credenciais reais (banco de dados, dispositivos faciais, servidores remotos).

O próprio sistema cria as tabelas necessárias automaticamente na primeira execução (`index.php`). Se preferir criar antecipadamente, use `schema.sql` como referência.

As contas de acesso ficam definidas diretamente no array `$usuarios_sistema` em `index.php` (veja o comentário no topo do array) — todas usam a senha de exemplo `MudarSenha123!`. **Troque essas senhas antes de qualquer uso real** e considere migrar essa lista para uma tabela no banco de dados.

## Estrutura de pastas

```
├── index.php                   # Painel principal (login, dashboard, importação, sincronização)
├── dashboard.php                 # Dashboard alternativo com métricas de refeitório
├── config.php                    # Credenciais e parâmetros centrais (lê o .env)
├── conexao.php                   # Conexão PDO padrão
├── helpers.php                   # Funções utilitárias compartilhadas
├── ajax_sincronizar.php           # Endpoint AJAX de sincronização sob demanda
├── receber_evento_facial.php      # Webhook que recebe eventos em tempo real dos dispositivos faciais
├── auto_import.php                # Importador automático de CSVs (uso interno/CLI)
├── sincronizar_remoto.php          # Sincronização legada via CSV remoto (uso interno/CLI)
├── sync.php                        # Ponte alternativa Postgres -> MySQL (uso interno/CLI)
├── gerar_relatorio_rede.php         # Exportação de relatório para pasta de rede (uso interno/CLI)
├── sync_incontrol.py                # Sincronizador contínuo em Python (processo separado)
├── download_logs.ps1                # Automação de exportação de logs do painel do fabricante
├── schema.sql                       # Referência da estrutura do banco de dados
└── .env.example                      # Modelo de variáveis de ambiente
```

## Segurança

- Nunca commite o arquivo `.env`.
- Os scripts marcados como "uso interno/CLI" não têm tela própria — são pensados para rodar via linha de comando ou agendador de tarefas, nunca acessados diretamente por URL. O `.htaccess` incluído bloqueia o acesso via navegador a esses arquivos.
- Use um usuário de banco de dados dedicado com privilégios restritos — nunca o usuário `root`.
- O endpoint `receber_evento_facial.php` autentica os dispositivos apenas pelo IP de origem (os equipamentos não suportam enviar credenciais) — mantenha-o acessível apenas pela rede interna, nunca exposto diretamente à internet.
- Sirva o sistema sempre via HTTPS.

## Uso

Código publicado como portfólio: pode ser lido e estudado à vontade. Para usar numa empresa, fale comigo.

---

Quer um sistema parecido para a sua empresa? Fale comigo pelo **[WhatsApp (82) 99602-1569](https://wa.me/5582996021569)** ou por **[e-mail](mailto:gabrielwesley4152@gmail.com)**: me conte o problema e eu digo como resolveria.

Desenvolvido por **Gabriel Wesley**: sistemas sob medida, automação e monitoramento. Veja outros projetos no [meu perfil](https://github.com/gabrielwesley4152-GW).
