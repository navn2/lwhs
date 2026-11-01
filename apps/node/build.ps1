# Windows version of build.sh - run from the ESP-IDF PowerShell, inside apps\node
#   .\build.ps1 client ours
#   .\build.ps1 server tls_psk tls13
param([string]$Role, [string]$Mode, [string]$Extra = "")
if (-not (Test-Path "cfg\wifi.cfg")) { Write-Error "Create cfg\wifi.cfg first (copy cfg\wifi.cfg.example and edit it)"; exit 1 }
$Name = "${Role}_${Mode}"
$Defaults = "sdkconfig.defaults;cfg/wifi.cfg;cfg/$Role.cfg;cfg/$Mode.cfg"
if ($Extra -ne "") { $Name = "${Name}_$Extra"; $Defaults = "$Defaults;cfg/$Extra.cfg" }
idf.py -B "build/$Name" -D "SDKCONFIG=build/$Name/sdkconfig" -D "SDKCONFIG_DEFAULTS=$Defaults" build
if ($LASTEXITCODE -eq 0) { Write-Host "Built build/$Name -> flash with: idf.py -B build/$Name -p COMx flash monitor" }
