param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$Target,
    [Parameter(Mandatory)][string]$Build,
    [Parameter(Mandatory)][string]$NativeLog,
    [int]$Jobs = 6
)
$ErrorActionPreference = 'Stop'
$project = (Resolve-Path "$PSScriptRoot/../tn-llama").Path
$library = (Resolve-Path "$Target/release/tn_runtime.lib").Path
$reported = [regex]::Match((Get-Content -Raw $NativeLog), 'native-static-libs:\s*([^\r\n]+)')
$libs = @($reported.Groups[1].Value -split '\s+' | Where-Object { $_ -match '^[\w.-]+\.lib$' })
if (!$libs) { throw 'Rust did not report any MSVC dependencies.' }
$meta = & cargo.exe metadata --manifest-path "$project/Cargo.toml" --locked --offline --format-version 1 --filter-platform x86_64-pc-windows-msvc | ConvertFrom-Json -Depth 100
if ($LASTEXITCODE) { throw 'Cargo metadata unavailable.' }
$paths = $meta.packages | Where-Object name -eq 'windows_x86_64_msvc' | ForEach-Object {
    Join-Path (Split-Path $_.manifest_path) 'lib'
}
$libs = foreach ($lib in $libs) {
    $match = $paths | ForEach-Object { Join-Path $_ $lib } | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($match) { $match.Replace('\', '/') } else { $lib }
}
$vswhere = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio/Installer/vswhere.exe'
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Visual Studio x64 C++ tools are required.' }
Import-Module "$vs/Common7/Tools/Microsoft.VisualStudio.DevShell.dll"
Enter-VsDevShell -VsInstallPath $vs -SkipAutomaticLocation -DevCmdArguments '-arch=x64 -host_arch=x64' | Out-Null
if (!(Get-Command ninja.exe -ErrorAction SilentlyContinue)) {
    $dir = & $vswhere -latest -products * -find 'Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe' | Select-Object -First 1
    if (!$dir) { throw 'Ninja is required.' }
    $env:PATH = (Split-Path $dir) + ';' + $env:PATH
}
$version = (Get-Content -Raw "$PSScriptRoot/../VERSION").Trim()
if ($version -notmatch '^\d{4}\.\d{2}\.\d{2}$') { throw 'Invalid TN release version.' }
$template = Join-Path $Source 'common/build-info.cpp.in'
$info = Get-Content -Raw -LiteralPath $template
$banner = 'fprintf(stderr, "TN-Llama ' + $version + ' (llama.cpp %s, commit %s)\n", llama_version, llama_commit());'
$updated = $info -replace 'fprintf\(stderr, "(version: |TN-Llama )[^\r\n]+;', $banner
if (!$updated.Contains($banner)) { throw 'Unable to identify the llama.cpp version banner.' }
[IO.File]::WriteAllText($template, $updated)
$cfg = @(
    '-G', 'Ninja', '-S', $Source, '-B', $Build,
    '-DCMAKE_BUILD_TYPE=Release', '-DBUILD_SHARED_LIBS=OFF',
    '-DLLAMA_BUILD_COMMIT=3f545bec',
    '-DLLAMA_BUILD_SERVER=ON', '-DLLAMA_BUILD_TESTS=OFF',
    '-DLLAMA_BUILD_EXAMPLES=OFF', '-DLLAMA_BUILD_TOOLS=ON',
    '-DLLAMA_BUILD_APP=OFF', '-DLLAMA_BUILD_UI=OFF', '-DLLAMA_USE_PREBUILT_UI=OFF',
    '-DGGML_NATIVE=OFF', '-DGGML_CUDA=OFF', '-DLLAMA_TN_GOVERNED=ON',
    "-DLLAMA_TN_PROJECT_ROOT=$project", "-DLLAMA_TN_RUNTIME_LIBRARY=$library",
    "-DLLAMA_TN_RUNTIME_NATIVE_LIBS=$($libs -join ';')"
)
& cmake.exe @cfg
if ($LASTEXITCODE) { throw 'Server configuration failed.' }
& cmake.exe --build $Build --config Release --target llama-server --parallel $Jobs
if ($LASTEXITCODE) { throw 'Server build failed.' }
