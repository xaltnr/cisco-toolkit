$ErrorActionPreference = "Stop"

$source = Join-Path $PSScriptRoot "dist\CiscoConfigToolkit.exe"
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
    throw "dist\CiscoConfigToolkit.exe was not found. Run build_windows.ps1 first."
}

$installDirectory = Join-Path $env:LOCALAPPDATA "Programs\CiscoConfigToolkit"
New-Item -ItemType Directory -Path $installDirectory -Force | Out-Null
$installedExecutable = Join-Path $installDirectory "CiscoConfigToolkit.exe"
Copy-Item -LiteralPath $source -Destination $installedExecutable -Force

$desktop = [Environment]::GetFolderPath("Desktop")
$shortcutPath = Join-Path $desktop "Cisco Config Toolkit.lnk"
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = $installedExecutable
$shortcut.WorkingDirectory = $installDirectory
$shortcut.Save()

Write-Host "Installed to: $installDirectory"
Write-Host "Desktop shortcut created: $shortcutPath"
Write-Host "User settings and reports are stored under: $env:LOCALAPPDATA\CiscoConfigToolkit"
