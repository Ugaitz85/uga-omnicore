$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    python -c "import sys; assert sys.version_info >= (3, 12), 'Python 3.12+ recomendado para Windows'"
    if ($LASTEXITCODE -ne 0) { throw 'Python 3.12+ requerido por este instalador Windows' }
    python -m unittest discover -s tests -v
    if ($LASTEXITCODE -ne 0) { throw 'Pruebas fallidas' }
} finally { Pop-Location }
