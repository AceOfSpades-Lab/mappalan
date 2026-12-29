# MappaLAN - avvio da PowerShell su Windows a 64 bit
#   irm https://raw.githubusercontent.com/AceOfSpades-Lab/mappalan/main/avvia.ps1 | iex
#
# Opzioni, da impostare prima del comando:
#   $env:MAPPALAN_TEMP = 1        solo per il prossimo avvio: alla chiusura cancella programma, mappe e community dal PC
#   $env:MAPPALAN_REF  = 'v3.6'   usa un'altra versione (senza controllo dell'impronta)
#
# Non installa nulla e non richiede diritti di amministratore.
# File generato: versione e impronta cambiano a ogni pubblicazione.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $version = '3.24'
    $appHash = '6e9919a03044f2a564ca574c0c4569ef0df8e177a0ca04ccdf15ad10f8f5ca5d'
    $pyVer = '3.14.10'
    $pyHash = '90905e64a840557d8c1bc4f5b74db3d7ee85e3ffb217611cac1c7813acea4159'
    $pyUrl = "https://www.python.org/ftp/python/$pyVer/python-$pyVer-embed-amd64.zip"
    $ref = if ($env:MAPPALAN_REF) { $env:MAPPALAN_REF } else { "v$version" }
    $check = -not $env:MAPPALAN_REF
    $temp = [bool]$env:MAPPALAN_TEMP
    if ($temp) { Remove-Item Env:MAPPALAN_TEMP }  # vale per un solo avvio: dimenticata nella finestra, farebbe perdere il lavoro
    $dir = $null
    try {
        if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitOperatingSystem) { throw 'Serve Windows a 64 bit.' }
        if ($ref -notmatch '^[A-Za-z0-9._-]+$') { throw 'MAPPALAN_REF non valido.' }
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

        if ($temp) { $dir = Join-Path ([IO.Path]::GetTempPath()) ('MappaLAN_' + [Guid]::NewGuid().ToString('N')) }
        else { $dir = Join-Path $env:LOCALAPPDATA 'MappaLAN' }
        New-Item -ItemType Directory -Force -Path $dir | Out-Null

        # 1. Programma: si scarica solo se manca o e' un'altra versione, e si usa solo se l'impronta e' quella attesa
        $app = Join-Path $dir 'mappalan.py'
        $new = Join-Path $dir 'mappalan.nuovo'
        if ($check -and (Test-Path -LiteralPath $app) -and (Get-FileHash -LiteralPath $app -Algorithm SHA256).Hash -eq $appHash) {
            Write-Host "MappaLAN $version"
        } else {
            try {
                Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/AceOfSpades-Lab/mappalan/$ref/mappalan.py" -OutFile $new
                if ($check) {
                    if ((Get-FileHash -LiteralPath $new -Algorithm SHA256).Hash -ne $appHash) { throw 'Il file scaricato non corrisponde alla versione pubblicata.' }
                    Write-Host "MappaLAN $version"
                } else {
                    $code = [IO.File]::ReadAllText($new)
                    if ($code -notmatch '(?m)^VERSION = "([\d.]+)"' -or -not $code.TrimEnd().EndsWith('main()')) { throw 'Il file scaricato non e'' MappaLAN o e'' incompleto.' }
                    Write-Host "MappaLAN $ref, scelta con MAPPALAN_REF: impronta non controllata." -ForegroundColor Yellow
                }
                Move-Item -Force -LiteralPath $new -Destination $app
            } catch {
                if (Test-Path -LiteralPath $new) { Remove-Item -Force -LiteralPath $new }
                if (-not (Test-Path -LiteralPath $app)) { throw }
                Write-Host "Aggiornamento non riuscito, uso la copia gia' presente. ($($_.Exception.Message))" -ForegroundColor Yellow
            }
        }

        # 2. Python: solo la prima volta, da python.org, con controllo dell'impronta e della firma digitale
        $py = Join-Path $dir "python-$pyVer"
        $exe = Join-Path $py 'python.exe'
        if (-not (Test-Path -LiteralPath $exe)) {
            Write-Host "Scarico Python $pyVer da python.org, circa 12 MB. Succede solo questa volta."
            $zip = Join-Path $dir 'python_tmp.zip'
            $tmp = Join-Path $dir 'python_tmp'
            foreach ($x in $tmp, $py) { if (Test-Path -LiteralPath $x) { Remove-Item -Recurse -Force -LiteralPath $x } }
            Invoke-WebRequest -UseBasicParsing -Uri $pyUrl -OutFile $zip
            if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $pyHash) {
                Remove-Item -Force -LiteralPath $zip
                throw 'Il Python scaricato non corrisponde a quello pubblicato da python.org.'
            }
            Expand-Archive -LiteralPath $zip -DestinationPath $tmp -Force
            foreach ($f in 'python.exe', 'python314.dll') {
                $s = Get-AuthenticodeSignature -LiteralPath (Join-Path $tmp $f)
                if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notlike '*O=Python Software Foundation*') {
                    Remove-Item -Recurse -Force -LiteralPath $tmp
                    throw "Firma digitale non valida: $f"
                }
            }
            Move-Item -LiteralPath $tmp -Destination $py
            Remove-Item -Force -LiteralPath $zip
        }
        $old = Join-Path $dir 'python'                # versione usata fino a MappaLAN 3.6
        if (Test-Path -LiteralPath $old) { Remove-Item -Recurse -Force -LiteralPath $old -ErrorAction SilentlyContinue }

        # 3. Avvio
        if ($temp) { Write-Host 'Modalita'' temporanea, solo per questo avvio: alla chiusura cancello tutto, anche il profilo. Chiudi con Ctrl+C, non con la X.' -ForegroundColor Yellow }
        else { Write-Host "Mappe e impostazioni in $dir. Per chiudere premi Ctrl+C." }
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
