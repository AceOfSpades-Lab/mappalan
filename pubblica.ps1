# Pubblica su GitHub il contenuto dell'ultimo "MappaLAN per GitHub.zip" scaricato.
# Richiede GitHub CLI gia' collegata (gh auth login).
& {
    $repo = 'AceOfSpades-Lab/mappalan'
    $files = 'immagini/mappa.png', 'immagini/vlan-porta.png', 'immagini/scelta-switch.png', 'immagini/tabella-mac.png', 'immagini/mappa-scura.png', '.gitignore', 'README.md', 'pubblica.ps1', 'mappalan.py', 'avvia.ps1'
    if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { Write-Host 'Manca GitHub CLI (gh).' -ForegroundColor Red; return }
    $down = Join-Path $HOME 'Downloads'
    try { $x = (New-Object -ComObject Shell.Application).NameSpace('shell:Downloads').Self.Path; if ($x) { $down = $x } } catch { }
    $zip = Get-ChildItem -Path $down -Filter 'MappaLAN per GitHub*.zip' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $zip) { Write-Host "Non trovo 'MappaLAN per GitHub.zip' in $down" -ForegroundColor Red; return }
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('mappalan_' + [Guid]::NewGuid().ToString('N'))
    try {
        Expand-Archive -LiteralPath $zip.FullName -DestinationPath $dir -ErrorAction Stop
        $code = [IO.File]::ReadAllText((Join-Path $dir 'mappalan.py'))
        if ($code -notmatch '(?m)^VERSION = "([\d.]+)"') { throw 'mappalan.py non valido.' }
        $ver = $Matches[1]
        Write-Host "Pubblico MappaLAN $ver da $($zip.Name)"
        $commit = $null
        foreach ($f in $files) {
            $url = "repos/$repo/contents/$f"
            $body = @{ message = "MappaLAN ${ver}: $f"; content = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $dir $f))) }
            $sha = gh api $url --jq .sha 2>$null
            if ($LASTEXITCODE -eq 0 -and $sha) { $body.sha = "$sha" }
            $json = Join-Path $dir 'richiesta.json'
            [IO.File]::WriteAllText($json, ($body | ConvertTo-Json -Compress))
            $commit = gh api -X PUT $url --input $json --jq .commit.sha
            if ($LASTEXITCODE -ne 0) { throw "Caricamento di $f non riuscito." }
            Write-Host "  ok  $f"
        }
        gh api "repos/$repo/git/ref/tags/v$ver" --silent 2>$null
        if ($LASTEXITCODE -ne 0) {
            gh api "repos/$repo/git/refs" -f "ref=refs/tags/v$ver" -f "sha=$commit" --silent
            if ($LASTEXITCODE -eq 0) { Write-Host "  ok  versione v$ver salvata" }
        }
        Write-Host "Fatto: https://github.com/$repo" -ForegroundColor Green
    } catch {
        Write-Host "Non pubblicato: $($_.Exception.Message)" -ForegroundColor Red
    } finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -Recurse -Force -LiteralPath $dir }
    }
}
