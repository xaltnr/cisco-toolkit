$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

python -m pip install -r requirements-build.txt
if ($LASTEXITCODE -ne 0) {
    throw "Python build dependencies could not be installed."
}

python -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --windowed `
    --name CiscoConfigToolkit `
    --specpath "$PSScriptRoot\build" `
    --workpath "$PSScriptRoot\build\work" `
    --distpath "$PSScriptRoot\dist" `
    "$PSScriptRoot\app.py"
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller failed to build the Windows application."
}

Write-Host "Application created: dist\CiscoConfigToolkit.exe"
