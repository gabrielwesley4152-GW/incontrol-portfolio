$ErrorActionPreference = 'Stop'
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
# ATENÇÃO: isto aceita QUALQUER certificado TLS (inclusive de um atacante em
# MITM) para todo o processo PowerShell. É necessário porque o painel do
# InControl (192.0.2.40) usa certificado autoassinado interno — mas é um
# risco residual. Ideal: instalar o certificado real do painel como confiável
# neste computador e remover esta linha.
[System.Net.ServicePointManager]::ServerCertificateValidationCallback = {$true}

# -----------------------------------------------------------------------------
# CREDENCIAIS — carregadas do arquivo .env (nunca hardcoded no script)
# -----------------------------------------------------------------------------
function Carregar-Env($caminho) {
    if (-not (Test-Path $caminho)) { return }
    Get-Content $caminho | ForEach-Object {
        $linha = $_.Trim()
        if ($linha -eq '' -or $linha.StartsWith('#') -or -not $linha.Contains('=')) { return }
        $partes = $linha.Split('=', 2)
        $chave = $partes[0].Trim()
        $valor = $partes[1].Trim()
        if ($chave -and -not (Test-Path "env:$chave")) {
            [Environment]::SetEnvironmentVariable($chave, $valor, 'Process')
        }
    }
}
Carregar-Env (Join-Path $PSScriptRoot '.env')

$incontrolUser = $env:INCONTROL_ADMIN_USER
$incontrolPass = $env:INCONTROL_ADMIN_PASS
if (-not $incontrolUser -or -not $incontrolPass) {
    throw "Credenciais INCONTROL_ADMIN_USER / INCONTROL_ADMIN_PASS não encontradas no .env"
}

# Pasta de destino do CSV acessível pelo Apache/PHP no XAMPP
$targetFolder = "C:\xampp\htdocs\Controle_Incontrol\CSV_Incontrol"
if (-not (Test-Path $targetFolder)) {
    New-Item -ItemType Directory -Path $targetFolder -Force | Out-Null
}

$edgePath = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
if (-not (Test-Path $edgePath)) { $edgePath = 'C:\Program Files\Microsoft\Edge\Application\msedge.exe' }

$userDataDir = "$env:TEMP\EdgeProfile_InControl"

Write-Host '[1/6] Abrindo navegador Edge isolado...' -ForegroundColor Cyan
$edgeArgs = @(
    '--remote-debugging-port=9222',
    "--user-data-dir=$userDataDir",
    '--ignore-certificate-errors',
    '--allow-insecure-localhost',
    '--no-first-run',
    'https://192.0.2.40:4445/#/login'
)
$proc = Start-Process -FilePath $edgePath -ArgumentList $edgeArgs -PassThru

# Aguarda a porta de depuração responder
$targets = $null
for ($i = 0; $i -lt 12; $i++) {
    Start-Sleep -Seconds 1
    try {
        $targets = Invoke-RestMethod -Uri 'http://localhost:9222/json' -ErrorAction Stop
        if ($targets) { break }
    } catch {}
}

if (-not $targets) { throw "Nao foi possivel conectar ao Edge na porta 9222." }

try {
    $pageTarget = $targets | Where-Object { $_.type -eq 'page' } | Select-Object -First 1
    $wsUrl = $pageTarget.webSocketDebuggerUrl

    $ws = New-Object System.Net.WebSockets.ClientWebSocket
    $ct = [System.Threading.CancellationToken]::None
    $connTask = $ws.ConnectAsync([Uri]$wsUrl, $ct)
    while (-not $connTask.IsCompleted) { Start-Sleep -Milliseconds 100 }

    function Send-CDP($method, $params) {
        if ($ws.State -ne [System.Net.WebSockets.WebSocketState]::Open) { return }
        $id = Get-Random
        $json = @{ id = $id; method = $method; params = $params } | ConvertTo-Json -Compress -Depth 10
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
        $segment = New-Object ArraySegment[byte] (,$bytes)
        $sendTask = $ws.SendAsync($segment, [System.Net.WebSockets.WebSocketMessageType]::Text, $true, $ct)
        while (-not $sendTask.IsCompleted) { Start-Sleep -Milliseconds 20 }
    }

    function Eval-JS($code) {
        if ($ws.State -ne [System.Net.WebSockets.WebSocketState]::Open) { return $null }
        $reqId = Get-Random
        $json = @{ id = $reqId; method = 'Runtime.evaluate'; params = @{ expression = $code; returnByValue = $true } } | ConvertTo-Json -Compress -Depth 10
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
        $segment = New-Object ArraySegment[byte] (,$bytes)
        $sendTask = $ws.SendAsync($segment, [System.Net.WebSockets.WebSocketMessageType]::Text, $true, $ct)
        while (-not $sendTask.IsCompleted) { Start-Sleep -Milliseconds 20 }

        $timeout = [DateTime]::Now.AddSeconds(10)
        while ([DateTime]::Now -lt $timeout) {
            $buffer = New-Object byte[] 65536
            $ms = New-Object System.IO.MemoryStream
            do {
                $resSegment = New-Object ArraySegment[byte] (,$buffer)
                $rcvTask = $ws.ReceiveAsync($resSegment, $ct)
                while (-not $rcvTask.IsCompleted) { Start-Sleep -Milliseconds 20 }
                if ($rcvTask.Result.Count -gt 0) {
                    $ms.Write($buffer, 0, $rcvTask.Result.Count)
                }
            } while (-not $rcvTask.Result.EndOfMessage)

            $ms.Seek(0, [System.IO.SeekOrigin]::Begin) | Out-Null
            $reader = New-Object System.IO.StreamReader($ms, [System.Text.Encoding]::UTF8)
            $responseStr = $reader.ReadToEnd()

            try {
                $resObj = $responseStr | ConvertFrom-Json
                if ($resObj.id -eq $reqId) {
                    if ($resObj.result -and $resObj.result.result) {
                        return $resObj.result.result.value
                    }
                    return $null
                }
            } catch {}
        }
        return $null
    }

    function Click-Coordinates($x, $y) {
        if (-not $x -or -not $y) { return }
        Send-CDP 'Input.dispatchMouseEvent' @{ type = 'mouseMoved'; x = [int]$x; y = [int]$y }
        Send-CDP 'Input.dispatchMouseEvent' @{ type = 'mousePressed'; button = 'left'; x = [int]$x; y = [int]$y; clickCount = 1 }
        Start-Sleep -Milliseconds 120
        Send-CDP 'Input.dispatchMouseEvent' @{ type = 'mouseReleased'; button = 'left'; x = [int]$x; y = [int]$y; clickCount = 1 }
    }

    Send-CDP 'Page.enable' @{}
    Send-CDP 'DOM.enable' @{}
    Send-CDP 'Page.setDownloadBehavior' @{ behavior = 'allow'; downloadPath = $targetFolder }
    Send-CDP 'Browser.setDownloadBehavior' @{ behavior = 'allow'; downloadPath = $targetFolder }

    Write-Host '[2/6] Preenchendo Login e Senha...' -ForegroundColor Cyan
    
    $evalLogin = @"
        (function() {
            var inputs = document.querySelectorAll('input');
            var userIn = document.querySelector('input[type="text"]') || inputs[0];
            var passIn = document.querySelector('input[type="password"]') || inputs[1];

            if (!userIn || !passIn) return 'AGUARDANDO';

            function setField(el, text) {
                el.focus();
                el.value = text;
                el.dispatchEvent(new Event('input', { bubbles: true }));
                el.dispatchEvent(new Event('change', { bubbles: true }));
                el.dispatchEvent(new Event('blur', { bubbles: true }));
            }

            setField(userIn, '$incontrolUser');
            setField(passIn, '$incontrolPass');

            var btn = Array.from(document.querySelectorAll('button')).find(function(b) {
                return b.innerText && b.innerText.trim().toLowerCase() === 'login';
            }) || document.querySelector('button');
            
            if (btn) {
                btn.click();
                return 'OK';
            }
            return 'AGUARDANDO_BOTAO';
        })()
"@

    for ($i = 0; $i -lt 15; $i++) {
        $loginStatus = Eval-JS $evalLogin
        if ($loginStatus -eq 'OK') {
            Write-Host '    -> Login e Senha efetuados com sucesso!' -ForegroundColor Green
            break
        }
        Start-Sleep -Seconds 1
    }

    Start-Sleep -Seconds 5

    Write-Host '[3/6] Redirecionando e Fechando Pop-ups...' -ForegroundColor Cyan
    Send-CDP 'Page.navigate' @{ url = 'https://192.0.2.40:4445/#/home/eventos-usuario' }
    Start-Sleep -Seconds 4

    $evalCloseModal = @'
        (function() {
            try {
                var checkboxes = document.querySelectorAll('input[type="checkbox"]');
                checkboxes.forEach(function(cb) {
                    try {
                        if (!cb.checked) {
                            cb.click();
                            cb.checked = true;
                            cb.dispatchEvent(new Event('change', { bubbles: true }));
                        }
                    } catch(e){}
                });

                var closeBtns = document.querySelectorAll('button, span, i, a, div, [aria-label]');
                closeBtns.forEach(function(el) {
                    var txt = (el.innerText || el.textContent || '').trim();
                    var aria = (el.getAttribute('aria-label') || '').toLowerCase();
                    var cls = (el.className || '').toString().toLowerCase();
                    if (txt === '×' || txt === 'X' || aria.indexOf('close') !== -1 || cls.indexOf('close') !== -1) {
                        try { el.click(); } catch(e){}
                    }
                });

                var overlays = document.querySelectorAll('.modal, .modal-backdrop, .cdk-overlay-backdrop, .cdk-overlay-container, bs-modal-backdrop, modal-container');
                overlays.forEach(function(o) {
                    try { o.remove(); } catch(e){}
                });
                document.body.classList.remove('modal-open');
                return 'MODAL_DISMISSED';
            } catch(e) {
                return 'ERROR: ' + e.message;
            }
        })()
'@
    Eval-JS $evalCloseModal | Out-Null
    Start-Sleep -Seconds 2

    # --- AGUARDA 30 SEGUNDOS ANTES DE CLICAR EM FILTROS ---
    Write-Host 'Aguardando 30 segundos antes de abrir Filtros...' -ForegroundColor Yellow
    for ($sec = 30; $sec -gt 0; $sec--) {
        Write-Host -NoNewline "`r    [Aguardando Filtros]: $sec segundos restantes... "
        Start-Sleep -Seconds 1
    }
    Write-Host "`n    -> Tempo de espera concluido!" -ForegroundColor Green

    # --- ETAPA 4: AÇÕES VIA COORDENADAS (FILTRO) ---
    Write-Host '[4/6] Executando rotina de Filtro pelas Coordenadas informadas...' -ForegroundColor Cyan
    
    # 1. Clicar em Filtros (X: 301 | Y: 206)
    Write-Host '    -> Clicando em Filtros em (X: 301, Y: 206)...' -ForegroundColor Yellow
    Click-Coordinates 301 206
    Start-Sleep -Seconds 2

    # 2. Scroll na posição (X: 517 | Y: 331)
    Write-Host '    -> Fazendo Scroll em (X: 517, Y: 331)...' -ForegroundColor Yellow
    Send-CDP 'Input.dispatchMouseEvent' @{ type = 'mouseMoved'; x = 517; y = 331 }
    Send-CDP 'Input.dispatchMouseEvent' @{ type = 'mouseWheel'; x = 517; y = 331; deltaX = 0; deltaY = 300 }
    Start-Sleep -Seconds 1.5

    # 3. Clicar no campo e digitar "refeitorio" (X: 320 | Y: 300)
    Write-Host '    -> Clicando e digitando "refeitorio" em (X: 320, Y: 300)...' -ForegroundColor Yellow
    Click-Coordinates 320 300
    Start-Sleep -Milliseconds 500

    Send-CDP 'Input.insertText' @{ text = 'refeitorio' }
    $evalTriggerInput = @'
        (function() {
            var el = document.activeElement;
            if (el) {
                if (!el.value) el.value = 'refeitorio';
                ['input', 'change', 'blur', 'keyup'].forEach(function(evt) {
                    el.dispatchEvent(new Event(evt, { bubbles: true }));
                });
            }
        })()
'@
    Eval-JS $evalTriggerInput | Out-Null
    Start-Sleep -Seconds 1

    # 4. Clicar em Filtrar (X: 426 | Y: 507)
    Write-Host '    -> Clicando em Filtrar em (X: 426, Y: 507)...' -ForegroundColor Yellow
    Click-Coordinates 426 507

    # Aguarda 10 segundos após aplicar o filtro
    Write-Host 'Aguardando 10 segundos para carregar o filtro...' -ForegroundColor Yellow
    for ($sec = 10; $sec -gt 0; $sec--) {
        Write-Host -NoNewline "`r    [Processando Filtro]: $sec segundos restantes... "
        Start-Sleep -Seconds 1
    }
    Write-Host "`n    -> Filtro aplicado com sucesso!" -ForegroundColor Green

    # --- ETAPA 5: EXPORTAÇÃO CSV VIA COORDENADAS ---
    Write-Host '[5/6] Exportando Relatorio para CSV...' -ForegroundColor Cyan
    
    # 1. Clicar em Exportar Relatório (X: 331 | Y: 143)
    Write-Host '    -> Clicando em Exportar Relatorio em (X: 331, Y: 143)...' -ForegroundColor Yellow
    Click-Coordinates 331 143
    Start-Sleep -Seconds 2

    # 2. Clicar na opção CSV (X: 315 | Y: 218)
    Write-Host '    -> Clicando na opcao CSV em (X: 315, Y: 218)...' -ForegroundColor Yellow
    Click-Coordinates 315 218

    # --- ETAPA 6: AGUARDA 2 MINUTOS (120 SEGUNDOS) ANTES DE FECHAR ---
    Write-Host '[6/6] Aguardando 2 minutos (120 segundos) antes de fechar a tela...' -ForegroundColor Cyan
    for ($sec = 120; $sec -gt 0; $sec--) {
        Write-Host -NoNewline "`r    [Contagem final]: $sec segundos restantes... "
        Start-Sleep -Seconds 1
    }
    Write-Host "`n    -> Tempo de espera concluido!" -ForegroundColor Green

    if ($ws.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
        $closeTask = $ws.CloseAsync([System.Net.WebSockets.WebSocketCloseStatus]::NormalClosure, 'Done', $ct)
    }

    $csvFile = Get-ChildItem -Path $targetFolder -Filter "*.csv" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($csvFile) {
        Write-Host "SUCESSO: Arquivo salvo em: $($csvFile.FullName)" -ForegroundColor Green
    } else {
        Write-Host 'ATENCAO: Verifique se o arquivo foi baixado corretamente.' -ForegroundColor Yellow
    }
} catch {
    Write-Host ('ERRO: ' + $_.Exception.Message) -ForegroundColor Red
} finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}