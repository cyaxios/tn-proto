param(
    [string]$Python = 'python.exe',
    [string]$Environment = (Join-Path $PSScriptRoot '.venv')
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Environment) {
    throw 'Choose an unused path for -Environment. The installer creates its own environment.'
}
foreach ($line in Get-Content -LiteralPath "$PSScriptRoot/SHA256SUMS") {
    if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { throw 'Invalid checksum record.' }
    $expected = $Matches[1]
    $name = $Matches[2]
    if ((Get-FileHash -LiteralPath "$PSScriptRoot/$name" -Algorithm SHA256).Hash -ne $expected) {
        throw "Checksum mismatch for $name"
    }
}
& $Python -I -c "import platform,sys;sys.exit(0 if sys.version_info[:2]==(3,12) and sys.platform=='win32' and platform.machine().lower()=='amd64' and sys.maxsize>2**32 else 1)"
if ($LASTEXITCODE) { throw 'The offline wheel set requires CPython 3.12 for Windows x64.' }
& $Python -I -m venv $Environment
if ($LASTEXITCODE) { throw 'Could not create the virtual environment.' }
$py = Join-Path $Environment 'Scripts/python.exe'
$wheels = @((Get-ChildItem -LiteralPath "$PSScriptRoot/wheels" -Filter '*.whl').FullName)
if ($wheels.Count -ne 2) { throw 'Expected two TN wheels.' }
& $py -I -m pip --isolated install --no-index --only-binary=:all: --disable-pip-version-check --no-cache-dir --find-links "$PSScriptRoot/deps" -c "$PSScriptRoot/requirements-win-x64.txt" @wheels
if ($LASTEXITCODE) { throw 'Offline installation failed.' }
& $py -I -m pip --isolated check
if ($LASTEXITCODE) { throw 'Dependency validation failed.' }
& $py -I "$PSScriptRoot/check.py"
if ($LASTEXITCODE) { throw 'TN verification failed.' }
Write-Output "Use $py to run TN applications."
