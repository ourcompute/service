# OURCOMPUTE installer — the people's GPU network.
#   irm https://ourcompute.org/install.ps1 | iex
# Downloads the package, puts `ourcompute` on your PATH, and hands you off to the
# setup walkthrough.
$ErrorActionPreference = "Stop"
$CDN = "https://ourcompute.org/download"
$Root = Join-Path $env:USERPROFILE ".ourcompute"
$Bin  = Join-Path $Root "app"

Write-Host "OURCOMPUTE hi - let's put your GPU on the people's network." -ForegroundColor Green

# ---- 1. download + unpack ----
$old = Join-Path $env:USERPROFILE ".freeai"
if (-not (Test-Path $Root) -and (Test-Path $old)) { Move-Item $old $Root }
New-Item -ItemType Directory -Force -Path $Root, $Bin | Out-Null
$zip = Join-Path $Root "ourcompute-windows.zip"
Write-Host "OURCOMPUTE downloading ourcompute-windows.zip ..."
Invoke-WebRequest -Uri "$CDN/ourcompute-windows.zip" -OutFile $zip -UseBasicParsing
Expand-Archive -Path $zip -DestinationPath $Bin -Force
$Node = Join-Path $Bin "OURCOMPUTE\bin\ourcompute-node.exe"

# ---- the wrapper: ourcompute <anything> goes to the node ----
$WrapDir = Join-Path $Root "bin"; New-Item -ItemType Directory -Force -Path $WrapDir | Out-Null
$Wrap = Join-Path $WrapDir "ourcompute.cmd"
"@`"node`" `"fullpath`"" | Out-Null
Set-Content -Path $Wrap -Encoding ASCII -Value "@echo off`r`n`"$Node`" %*"
$cur = [Environment]::GetEnvironmentVariable("Path", "User")
if ($cur -notlike "*$WrapDir*") {
  [Environment]::SetEnvironmentVariable("Path", "$cur;$WrapDir", "User")
  Write-Host "OURCOMPUTE added $WrapDir to your PATH (new shells)."
}

# ---- 2. the walkthrough (TUI) ----
Write-Host "OURCOMPUTE welcome to the people's GPU network." -ForegroundColor Green
& $Node setup
