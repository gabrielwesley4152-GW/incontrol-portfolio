import os
import mysql.connector
import time
from datetime import datetime

# -----------------------------------------------------------------------------
# CARREGAMENTO DE VARIÁVEIS DE AMBIENTE (.env)
# Credenciais nunca devem ficar em texto puro no código-fonte.
# -----------------------------------------------------------------------------
def carregar_env(caminho):
    if not os.path.isfile(caminho):
        return
    with open(caminho, 'r', encoding='utf-8') as f:
        for linha in f:
            linha = linha.strip()
            if not linha or linha.startswith('#') or '=' not in linha:
                continue
            chave, valor = linha.split('=', 1)
            chave = chave.strip()
            valor = valor.strip()
            if chave and chave not in os.environ:
                os.environ[chave] = valor

carregar_env(os.path.join(os.path.dirname(os.path.abspath(__file__)), '.env'))

# -----------------------------------------------------------------------------
# CONFIGURAÇÕES
# -----------------------------------------------------------------------------

INTERVALO_SEGUNDOS = 60

# Banco de Dados do InControl Web (MySQL no Servidor do fabricante)
INCONTROL_DB = {
    'host': os.environ.get('INCONTROL_MYSQL_HOST', ''),
    'port': int(os.environ.get('INCONTROL_MYSQL_PORT', '3306')),
    'database': os.environ.get('INCONTROL_MYSQL_DB', ''),
    'user': os.environ.get('INCONTROL_MYSQL_USER', ''),
    'password': os.environ.get('INCONTROL_MYSQL_PASS', ''),
}

# Banco de Dados do Painel (mesmas credenciais usadas pelo PHP em config.php)
DASHBOARD_DB = {
    'host': os.environ.get('DB_HOST', '127.0.0.1'),
    'port': 3306,
    'user': os.environ.get('DB_USER', ''),
    'password': os.environ.get('DB_PASS', ''),
    'database': os.environ.get('DB_NAME', ''),
}

# -----------------------------------------------------------------------------
# FUNÇÃO PRINCIPAL DE SINCRONIZAÇÃO
# -----------------------------------------------------------------------------

def sincronizar_acessos():
    hora_atual = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    print(f"[{hora_atual}] Verificando novos acessos no InControl...")

    try:
        # 1. Busca a última data salva no MySQL do Painel Dashboard
        conn_dash = mysql.connector.connect(**DASHBOARD_DB)
        cursor_dash = conn_dash.cursor(dictionary=True)

        cursor_dash.execute("SELECT MAX(data_hora) AS ultima_data FROM acessos_refeitorio")
        result = cursor_dash.fetchone()
        ultima_data = result['ultima_data'] if result and result['ultima_data'] else '2000-01-01 00:00:00'

        # 2. Conecta no MySQL do InControl (Servidor)
        conn_inc = mysql.connector.connect(**INCONTROL_DB)
        cursor_inc = conn_inc.cursor(dictionary=True)

        query_inc = """
            SELECT 
                COALESCE(u.nome, 'Não Identificado') AS usuario_nome,
                COALESCE(u.matricula, '') AS matricula,
                COALESCE(d.nome, 'Outros / Terceiros') AS departamento,
                'Facial' AS credencial_tipo,
                COALESCE(dev.nome, 'Dispositivo') AS dispositivo,
                COALESCE(p.nome, 'Porta') AS ponto_acesso,
                e.data_hora AS data_hora,
                'Acesso Liberado' AS status_evento
            FROM eventos_acesso e
            LEFT JOIN usuarios u ON e.usuario_id = u.id
            LEFT JOIN departamentos d ON u.departamento_id = d.id
            LEFT JOIN dispositivos dev ON e.dispositivo_id = dev.id
            LEFT JOIN pontos_acesso p ON e.ponto_acesso_id = p.id
            WHERE e.data_hora > %s
              AND (p.nome IS NULL OR (UPPER(p.nome) NOT LIKE '%%SAIDA%%' AND UPPER(p.nome) NOT LIKE '%%SAÍDA%%'))
            ORDER BY e.data_hora ASC;
        """

        cursor_inc.execute(query_inc, (str(ultima_data),))
        novos_eventos = cursor_inc.fetchall()

        if not novos_eventos:
            print("   └─ [i] Nenhum novo evento encontrado neste ciclo.")
        else:
            # 3. Insere os novos eventos no MySQL do Dashboard
            query_insert = """
                INSERT INTO acessos_refeitorio 
                (usuario_nome, matricula, departamento, credencial_tipo, dispositivo, ponto_acesso, data_hora, status_evento)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """

            inseridos = 0
            for ev in novos_eventos:
                valores = (
                    ev['usuario_nome'],
                    ev['matricula'],
                    ev['departamento'],
                    ev['credencial_tipo'],
                    ev['dispositivo'],
                    ev['ponto_acesso'],
                    ev['data_hora'],
                    ev['status_evento']
                )
                cursor_dash.execute(query_insert, valores)
                inseridos += 1

            conn_dash.commit()
            print(f"   └─ [✔] Sucesso! {inseridos} novo(s) acesso(s) sincronizado(s).")

        cursor_inc.close()
        conn_inc.close()
        cursor_dash.close()
        conn_dash.close()

    except Exception as err:
        print(f"   └─ [❌] Erro ao sincronizar: {err}")

# -----------------------------------------------------------------------------
# EXECUÇÃO CONTÍNUA
# -----------------------------------------------------------------------------

if __name__ == '__main__':
    print("==========================================================")
    print("   SINCRONIZADOR AUTOMÁTICO INCONTROL -> MYSQL (XAMPP)    ")
    print("==========================================================")
    print(f"[*] Monitorando a cada {INTERVALO_SEGUNDOS} segundos.")
    print("[*] Pressione CTRL + C a qualquer momento para encerrar.\n")

    try:
        while True:
            sincronizar_acessos()
            time.sleep(INTERVALO_SEGUNDOS)
    except KeyboardInterrupt:
        print("\n\n[!] Sincronizador encerrado pelo usuário.")