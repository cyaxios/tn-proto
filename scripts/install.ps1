param(
    [string]$Python = 'python.exe',
    [string]$Environment = (Join-Path $PSScriptRoot '.venv')
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Environment) {
    throw 'Choose an unused path for -Environment. The installer creates its own environment.'
}
$verified = @{}
foreach ($line in Get-Content -LiteralPath "$PSScriptRoot/SHA256SUMS" -Encoding utf8) {
    if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { throw 'Invalid checksum record.' }
    $expected = $Matches[1]
    $name = $Matches[2]
    if ((Get-FileHash -LiteralPath "$PSScriptRoot/$name" -Algorithm SHA256).Hash -ne $expected) {
        throw "Checksum mismatch for $name"
    }
    $verified[$name] = $true
}
foreach ($name in 'check.py', 'PYTHON', 'VERSION', 'requirements-win-x64.txt') {
    if (!$verified[$name]) { throw "Missing checksum for $name" }
}
foreach ($dir in 'wheels', 'deps') {
    foreach ($file in Get-ChildItem -LiteralPath "$PSScriptRoot/$dir" -File -Force) {
        if (!$verified["$dir/$($file.Name)"] -or $file.Extension -ne '.whl') {
            throw "Unexpected file in $dir, $($file.Name)"
        }
    }
}
$packages = @(& $Python -I "$PSScriptRoot/check.py" --requirements)
if ($LASTEXITCODE -or !$packages) {
    $version = (Get-Content -LiteralPath "$PSScriptRoot/PYTHON" -Raw).Trim()
    throw "Use standard CPython $version for Windows x64 with this archive."
}
& $Python -I -m venv $Environment
if ($LASTEXITCODE) { throw 'Could not create the virtual environment.' }
$py = Join-Path $Environment 'Scripts/python.exe'
$offline = @('--no-index', '--only-binary=:all:', '--disable-pip-version-check', '--no-cache-dir')
& $py -I -m pip --isolated install @offline --find-links "$PSScriptRoot/deps" --require-hashes -r "$PSScriptRoot/requirements-win-x64.txt"
if ($LASTEXITCODE) { throw 'Offline dependency installation failed.' }
& $py -I -m pip --isolated install @offline --find-links "$PSScriptRoot/wheels" @packages
if ($LASTEXITCODE) { throw 'Offline TN installation failed.' }
& $py -I -m pip --isolated check
if ($LASTEXITCODE) { throw 'Dependency validation failed.' }
& $py -I "$PSScriptRoot/check.py"
if ($LASTEXITCODE) { throw 'TN verification failed.' }
Write-Output "Use $py to run TN applications."
