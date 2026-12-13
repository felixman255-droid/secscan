# install.ps1 - baixa os binarios (com verificacao SHA-256) e cria o venv com semgrep
# Uso: powershell -ExecutionPolicy Bypass -File install.ps1
$ErrorActionPreference = "Stop"

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
# plugin instalado: instala na pasta de dados, que sobrevive a atualizacoes
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$dest = (& python -B (Join-Path $here "secscan.py") --home | Select-Object -Last 1)
if ($LASTEXITCODE -ne 0 -or -not $dest) { throw "nao consegui descobrir a pasta de instalacao (python no PATH?)" }
$bin  = Join-Path $dest "bin"
$tmp  = Join-Path $env:TEMP ("secscan-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $bin, $tmp | Out-Null

$arm = $env:PROCESSOR_ARCHITECTURE -eq "ARM64"
$glArch  = if ($arm) { "arm64" } else { "x64" }
$osvArch = if ($arm) { "arm64" } else { "amd64" }

# Versoes fixas: o secscan.py depende do formato JSON destas ferramentas.
# Os hashes abaixo vem dos arquivos de checksum oficiais de cada release.
# Trocar de versao exige revalidar o parsing: python -m unittest discover -s tests
$glVer  = "8.30.1"
$osvVer = "2.7.1"
$trvVer = "0.76.2"

$glSha = @{
  "x64"   = "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e"
  "arm64" = "b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f"
}
$osvSha = @{
  "amd64" = "7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800"
  "arm64" = "5f3998b55c9268f8468502bbcb60645038fd5b145ee5e685e6ae2a32e923afc7"
}
$trvSha = @{
  "64bit" = "691f737a7e5566a673c3a74dab9160552ec32101e953b659e5c77443d16dddb6"
}

function Assert-Hash($path, $expected, $label) {
  $actual = (Get-FileHash -Path $path -Algorithm SHA256).Hash.ToLower()
  if ($actual -ne $expected) {
    $msg = "$label : checksum nao confere.`n  esperado: $expected`n  obtido:   $actual`n" +
           "Binario descartado. Verifique a conexao ou se a release foi alterada."
    throw $msg
  }
  Write-Host "  sha256 ok"
}

Write-Host "> gitleaks $glVer ($glArch)"
$glZip = Join-Path $tmp "gitleaks.zip"
Invoke-WebRequest -UseBasicParsing -OutFile $glZip `
  "https://github.com/gitleaks/gitleaks/releases/download/v$glVer/gitleaks_${glVer}_windows_${glArch}.zip"
Assert-Hash $glZip $glSha[$glArch] "gitleaks"
Expand-Archive -Path $glZip -DestinationPath $tmp -Force
Move-Item -Force (Join-Path $tmp "gitleaks.exe") (Join-Path $bin "gitleaks.exe")

Write-Host "> osv-scanner $osvVer ($osvArch)"
$osvPath = Join-Path $bin "osv-scanner.exe"
Invoke-WebRequest -UseBasicParsing -OutFile $osvPath `
  "https://github.com/google/osv-scanner/releases/download/v$osvVer/osv-scanner_windows_${osvArch}.exe"
Assert-Hash $osvPath $osvSha[$osvArch] "osv-scanner"

Write-Host "> trivy $trvVer (64bit)"
$trvZip = Join-Path $tmp "trivy.zip"
Invoke-WebRequest -UseBasicParsing -OutFile $trvZip `
  "https://github.com/aquasecurity/trivy/releases/download/v$trvVer/trivy_${trvVer}_windows-64bit.zip"
Assert-Hash $trvZip $trvSha["64bit"] "trivy"
Expand-Archive -Path $trvZip -DestinationPath $tmp -Force
Move-Item -Force (Join-Path $tmp "trivy.exe") (Join-Path $bin "trivy.exe")

Write-Host "> semgrep (venv isolado, versao fixa)"
& python -m venv (Join-Path $dest ".venv")
$py = Join-Path $dest ".venv\Scripts\python.exe"
& $py -m pip install --quiet --upgrade pip
# Versao fixa: o parser depende do formato JSON e das mensagens desta versao.
# Trocar exige revalidar com: python -m unittest discover -s tests
& $py -m pip install --quiet "semgrep==1.187.0"
$semgrep = Join-Path $dest ".venv\Scripts\semgrep.exe"

Write-Host "> pre-cache dos rulesets (permite rodar offline depois)"
# No PowerShell 5.1, com "Stop", redirecionar o stderr de um .exe torna fatal a primeira linha,
# e o semgrep escreve a mensagem de sucesso no stderr. O que decide aqui e o codigo de saida.
$modoAnterior = $ErrorActionPreference
$ErrorActionPreference = "Continue"
foreach ($pack in @("p/default", "p/nodejs", "p/python", "p/golang",
                    "p/java", "p/ruby", "p/php", "p/rust", "p/csharp")) {
  & $semgrep scan --config $pack --validate *> $null
  if ($LASTEXITCODE -eq 0) { Write-Host "  $pack" }
  else { Write-Warning "  $pack nao pode ser baixado agora (sera buscado na primeira execucao)" }
}
$ErrorActionPreference = $modoAnterior

# O bundle de checks do trivy NAO e pre-aquecido de proposito.
# `trivy config` roda com --skip-check-update e --cache-dir apontando para
# cache\trivy (vazio), entao ele usa sempre o bundle EMBUTIDO no binario
# 0.76.2 - identico em Windows, Linux e macOS. Pre-aquecer criaria divergencia:
# Linux/macOS usariam o bundle OCI e o Windows (bug de path no download) cairia
# no embutido, gerando achados diferentes entre maquinas.

Remove-Item -Recurse -Force $tmp

Write-Host ""
Write-Host "Instalado em: $dest"
& (Join-Path $bin "gitleaks.exe") version
& (Join-Path $bin "osv-scanner.exe") --version | Select-Object -First 1
& (Join-Path $bin "trivy.exe") --version | Select-Object -First 1
& $semgrep --version
