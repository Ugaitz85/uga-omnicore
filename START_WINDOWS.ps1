$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    python -m omega @args
    if ($LASTEXITCODE -ne 0) { throw "Omega devolvio $LASTEXITCODE" }
} finally { Pop-Location }
