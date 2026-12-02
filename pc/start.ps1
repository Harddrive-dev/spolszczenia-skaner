# GryPoPolsku.pl – „Kopia i skaner spolszczeń”: przygotowanie narzędzi i start programu (Windows PowerShell 5.1+)
# Pierwsze uruchomienie pobiera do folderu „narzedzia” (bez instalowania w systemie, bez praw administratora):
#   Node.js (silnik programu), 7-Zip (zaglądanie do archiwów), megatools (linki Mega), ClamAV (antywirus).
# Każde następne uruchomienie: aktualizacja programu z GitHuba (repozytorium spolszczenia-skaner) i start.
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$KAT = Split-Path -Parent $MyInvocation.MyCommand.Path
$N = Join-Path $KAT "narzedzia"
New-Item -ItemType Directory -Force $N | Out-Null
$Host.UI.RawUI.WindowTitle = "GryPoPolsku - Kopia i skaner spolszczeń (nie zamykaj tego okna)"
$UA = @{ "User-Agent" = "SpolszczeniaBot/1.0 (+https://grypopolsku.pl)" }
function Pobierz($url, $plik) { Write-Host "    $url"; Invoke-WebRequest -Uri $url -OutFile $plik -UseBasicParsing -Headers $UA }
function Rozpakuj($zip, $cel) { if (Test-Path $cel) { Remove-Item $cel -Recurse -Force }; Expand-Archive -Path $zip -DestinationPath $cel -Force; Remove-Item $zip -Force }
# folder z plikiem $exe gdziekolwiek w środku rozpakowanego archiwum → przenieś jako $docel
function Wyjmij($folder, $exe, $docel) {
  $f = Get-ChildItem -Path $folder -Recurse -Filter $exe | Select-Object -First 1
  if (-not $f) { throw "w paczce nie ma $exe" }
  if (Test-Path $docel) { Remove-Item $docel -Recurse -Force }
  Move-Item $f.DirectoryName $docel
  if (Test-Path $folder) { Remove-Item $folder -Recurse -Force }
}
Write-Host ""
Write-Host "  GryPoPolsku.pl - Kopia i skaner spolszczeń" -ForegroundColor Yellow
Write-Host ""

# 0) najnowsza wersja programu z GitHuba (gdy nie ma internetu – zostaje obecna).
#    (2.12) Po numerze ostatniej zmiany (commit), a nie „main” – adres „main” GitHub trzyma kilka minut w pamięci i dawał starą wersję.
$RAW = "https://raw.githubusercontent.com/Harddrive-dev/spolszczenia-skaner/main"
try { $sha = (Invoke-RestMethod -Uri "https://api.github.com/repos/Harddrive-dev/spolszczenia-skaner/commits/main" -Headers $UA -TimeoutSec 20).sha; if ($sha -match '^[0-9a-f]{40}$') { $RAW = "https://raw.githubusercontent.com/Harddrive-dev/spolszczenia-skaner/$sha" } } catch { }
foreach ($p in @(@("pc/app.mjs", "app.mjs"), @("pc/okno.html", "okno.html"), @("skan.mjs", "skan.mjs"), @("pc/start.ps1", "start.ps1"), @("pc/INSTRUKCJA.txt", "INSTRUKCJA.txt"))) {
  try {
    $t = Join-Path $KAT ($p[1] + ".nowy")
    Invoke-WebRequest -Uri "$RAW/$($p[0])" -OutFile $t -UseBasicParsing -Headers $UA
    if ((Get-Item $t).Length -gt 500) { Move-Item -Force $t (Join-Path $KAT $p[1]) } else { Remove-Item $t -Force }
  } catch { Write-Host "  (nie udało się sprawdzić aktualizacji $($p[1]) - zostaje obecna)" -ForegroundColor DarkGray }
}

# 1) Node.js – sprawdzony odciskiem SHA-256 z nodejs.org
$node = Join-Path $N "node\node.exe"
if (-not (Test-Path $node)) {
  Write-Host "  [1/4] Pobieram Node.js (silnik programu, ok. 30 MB)..."
  $idx = Invoke-RestMethod -Uri "https://nodejs.org/dist/index.json" -Headers $UA
  $v = ($idx | Where-Object { $_.lts -and ($_.files -contains "win-x64-zip") } | Select-Object -First 1).version
  $zip = Join-Path $N "node.zip"
  Pobierz "https://nodejs.org/dist/$v/node-$v-win-x64.zip" $zip
  $sumy = [Text.Encoding]::ASCII.GetString((Invoke-WebRequest -Uri "https://nodejs.org/dist/$v/SHASUMS256.txt" -UseBasicParsing -Headers $UA).RawContentStream.ToArray())
  $h = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
  if ($sumy -notmatch "$h\s+node-$v-win-x64\.zip") { Remove-Item $zip -Force; throw "Node.js: odcisk pliku się nie zgadza - przerwano (spróbuj jeszcze raz)" }
  Rozpakuj $zip (Join-Path $N "node-tmp")
  Wyjmij (Join-Path $N "node-tmp") "node.exe" (Join-Path $N "node")
}

# 2) 7-Zip – zainstalowany w systemie albo wersja w folderze narzedzia
$sz = Join-Path $env:ProgramFiles "7-Zip\7z.exe"
$szN = Join-Path $N "7zip\7z.exe"
if (-not (Test-Path $sz) -and -not (Test-Path $szN)) {
  Write-Host "  [2/4] Pobieram 7-Zip (zaglądanie do archiwów)..."
  $html = (Invoke-WebRequest -Uri "https://www.7-zip.org/download.html" -UseBasicParsing -Headers $UA).Content
  $ver = [regex]::Match($html, 'a/7z(\d{4})-x64\.(exe|msi)').Groups[1].Value
  if (-not $ver) { throw "7-Zip: nie znaleziono pliku do pobrania" }
  $msi = Join-Path $N "7z.msi"
  Pobierz "https://www.7-zip.org/a/7z$ver-x64.msi" $msi
  # rozpakowanie instalatora MSI bez instalowania (bez praw administratora)
  $t = Join-Path $N "7zip-tmp"
  Start-Process msiexec.exe -ArgumentList @("/a", "`"$msi`"", "/qn", "TARGETDIR=`"$t`"") -Wait -WindowStyle Hidden
  Remove-Item $msi -Force
  Wyjmij $t "7z.exe" (Join-Path $N "7zip")
}
$szDir = if (Test-Path $sz) { Split-Path $sz } else { Join-Path $N "7zip" }

# 3) megatools – publiczne linki Mega (najnowsza wersja z xff.cz/megatools)
$mt = Join-Path $N "megatools\megatools.exe"
if (-not (Test-Path $mt)) {
  Write-Host "  [3/4] Pobieram megatools (linki Mega)..."
  try {
    $html = (Invoke-WebRequest -Uri "https://xff.cz/megatools/builds/builds/" -UseBasicParsing -Headers $UA).Content
    $plik = [regex]::Matches($html, 'megatools-([\d.]+)-win64\.zip') | ForEach-Object { $_.Value } | Sort-Object -Unique | Sort-Object { [version]($_ -replace '^megatools-|-win64\.zip$', '') } | Select-Object -Last 1
    $zip = Join-Path $N "megatools.zip"
    Pobierz "https://xff.cz/megatools/builds/builds/$plik" $zip
    Rozpakuj $zip (Join-Path $N "megatools-tmp")
    Wyjmij (Join-Path $N "megatools-tmp") "megatools.exe" (Join-Path $N "megatools")
  } catch { Write-Host "  megatools: nie udało się ($($_.Exception.Message)) - linki Mega trafią na listę ręczną" -ForegroundColor DarkYellow }
}

# 4) ClamAV – najnowsza wersja z GitHuba Cisco-Talos (paczka ZIP, bez instalowania)
$cd = Join-Path $N "clamav\clamd.exe"
if (-not (Test-Path $cd)) {
  Write-Host "  [4/4] Pobieram ClamAV (antywirus, ok. 220 MB)..."
  try {
    $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/Cisco-Talos/clamav/releases?per_page=30" -Headers $UA
    $a = $rel | Where-Object { -not $_.prerelease } | ForEach-Object { $_.assets } | Where-Object { $_.name -match '^clamav-\d+\.\d+\.\d+\.win\.x64\.zip$' } |
      Sort-Object { [version]($_.name -replace '^clamav-|\.win\.x64\.zip$', '') } | Select-Object -Last 1
    if (-not $a) { throw "nie znaleziono paczki dla Windows" }
    $zip = Join-Path $N "clamav.zip"
    Pobierz $a.browser_download_url $zip
    Rozpakuj $zip (Join-Path $N "clamav-tmp")
    Wyjmij (Join-Path $N "clamav-tmp") "clamd.exe" (Join-Path $N "clamav")
  } catch { Write-Host "  ClamAV: nie udało się ($($_.Exception.Message)) - skanuje tylko Defender" -ForegroundColor DarkYellow }
}

# folder Pobrane (może być przeniesiony na inny dysk)
try { $env:GP_POBRANE = (New-Object -ComObject Shell.Application).NameSpace('shell:Downloads').Self.Path } catch { }
$env:GP_NARZEDZIA = $N
$env:PATH = "$szDir;$(Join-Path $N 'megatools');$(Join-Path $N 'clamav');$env:PATH"
Write-Host ""
Write-Host "  Uruchamiam program - okno otworzy się w przeglądarce." -ForegroundColor Green
& $node (Join-Path $KAT "app.mjs")
if ($LASTEXITCODE -ne 0) { Write-Host ""; Write-Host "  Program zakończył się błędem (kod $LASTEXITCODE)." -ForegroundColor Red; exit 1 }
