# MappaLAN - avvio da PowerShell su Windows a 64 bit
#   irm https://raw.githubusercontent.com/AceOfSpades-Lab/mappalan/main/avvia.ps1 | iex
#
# Opzioni, da impostare prima del comando:
#   $env:MAPPALAN_TEMP = 1        alla chiusura cancella programma, mappa e community dal PC
#   $env:MAPPALAN_REF  = 'v3.0'   usa una versione precisa invece dell'ultima
#
# Non installa nulla e non richiede diritti di amministratore.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $pyUrl = 'https://www.python.org/ftp/python/3.13.2/python-3.13.2-embed-amd64.zip'
    $ref = if ($env:MAPPALAN_REF) { $env:MAPPALAN_REF } else { 'main' }
    $temp = [bool]$env:MAPPALAN_TEMP
    $dir = $null
    try {
        if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitOperatingSystem) { throw 'Serve Windows a 64 bit.' }
        if ($ref -notmatch '^[A-Za-z0-9._-]+$') { throw 'MAPPALAN_REF non valido.' }
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

        if ($temp) { $dir = Join-Path ([IO.Path]::GetTempPath()) ('MappaLAN_' + [Guid]::NewGuid().ToString('N')) }
        else { $dir = Join-Path $env:LOCALAPPDATA 'MappaLAN' }
        New-Item -ItemType Directory -Force -Path $dir | Out-Null

        # 1. Programma: ultima versione, oppure la copia gia' presente se manca Internet
        $app = Join-Path $dir 'mappalan.py'
        $new = Join-Path $dir 'mappalan.nuovo'
        try {
            Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/AceOfSpades-Lab/mappalan/$ref/mappalan.py" -OutFile $new
            $code = [IO.File]::ReadAllText($new)
            if ($code -notmatch '(?m)^VERSION = "([\d.]+)"' ) { throw 'Il file scaricato non e'' MappaLAN.' }
            $version = $Matches[1]
            if (-not $code.TrimEnd().EndsWith('main()')) { throw 'Scaricamento incompleto.' }
            Move-Item -Force -LiteralPath $new -Destination $app
            Write-Host "MappaLAN $version"
        } catch {
            if (Test-Path -LiteralPath $new) { Remove-Item -Force -LiteralPath $new }
            if (-not (Test-Path -LiteralPath $app)) { throw }
            Write-Host "Aggiornamento non riuscito, uso la copia gia' presente. ($($_.Exception.Message))" -ForegroundColor Yellow
        }

        # 2. Python: solo la prima volta, da python.org, con controllo della firma digitale
        $py = Join-Path $dir 'python'
        $exe = Join-Path $py 'python.exe'
        if (-not (Test-Path -LiteralPath $exe)) {
            Write-Host 'Primo avvio: scarico Python da python.org, circa 11 MB.'
            $zip = Join-Path $dir 'python_tmp.zip'
            $tmp = Join-Path $dir 'python_tmp'
            foreach ($x in $tmp, $py) { if (Test-Path -LiteralPath $x) { Remove-Item -Recurse -Force -LiteralPath $x } }
            Invoke-WebRequest -UseBasicParsing -Uri $pyUrl -OutFile $zip
            Expand-Archive -LiteralPath $zip -DestinationPath $tmp -Force
            foreach ($f in 'python.exe', 'python313.dll') {
                $s = Get-AuthenticodeSignature -LiteralPath (Join-Path $tmp $f)
                if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notlike '*O=Python Software Foundation*') {
                    Remove-Item -Recurse -Force -LiteralPath $tmp
                    throw "Firma digitale non valida: $f"
                }
            }
            Move-Item -LiteralPath $tmp -Destination $py
            Remove-Item -Force -LiteralPath $zip
        }

        # 3. Avvio
        if ($temp) { Write-Host 'Modalita'' temporanea: alla chiusura cancello tutto. Chiudi con Ctrl+C, non con la X.' -ForegroundColor Yellow }
        else { Write-Host "Mappa e impostazioni in $dir. Per chiudere premi Ctrl+C." }
        $ErrorActionPreference = 'Continue'
        & $exe $app --dati (Join-Path $dir 'mappalan_dati.json')
    } catch {
        Write-Host "MappaLAN non avviato: $($_.Exception.Message)" -ForegroundColor Red
    } finally {
        if ($temp -and $dir -and (Test-Path -LiteralPath $dir)) {
            Start-Sleep -Milliseconds 500
            Remove-Item -Recurse -Force -LiteralPath $dir -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $dir) { Write-Host "Cancella a mano: $dir" -ForegroundColor Yellow }
        }
    }
}
