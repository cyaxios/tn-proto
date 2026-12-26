param([Parameter(Mandatory)][string]$Source)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot/..").Path
$archive = "$root/vendor/llama.cpp.tar.gz"
$pin = Get-Content -Raw "$root/vendor/llama.cpp.json" | ConvertFrom-Json
if ((Get-FileHash $archive).Hash -ne $pin.sha256) { throw 'llama.cpp archive checksum mismatch.' }
if (Test-Path $Source) { throw "Use an empty build location. $Source already exists." }
New-Item -ItemType Directory -Path $Source | Out-Null
tar.exe -xzf $archive -C $Source
if ($LASTEXITCODE) { throw 'Unable to extract llama.cpp.' }
$previous = $env:GIT_CEILING_DIRECTORIES
$patch = "$root/tn-llama/patches/llama.cpp/tn-governed-loop.patch"
try {
    # Git can skip paths when a source archive is nested inside another checkout.
    $env:GIT_CEILING_DIRECTORIES = Split-Path (Resolve-Path $Source).Path -Parent
    git.exe -C $Source apply --no-index $patch
    if ($LASTEXITCODE) { throw 'Unable to apply the governed server patch.' }
    git.exe -C $Source apply --no-index --check --reverse $patch
    if ($LASTEXITCODE) { throw 'Incomplete TN server patch.' }
    if (!(Select-String -Quiet -LiteralPath "$Source/tools/server/server.cpp" -SimpleMatch 'TN_LLAMA_CONFIG')) {
        throw 'The governed server entry point is missing.'
    }
} finally {
    $env:GIT_CEILING_DIRECTORIES = $previous
}
