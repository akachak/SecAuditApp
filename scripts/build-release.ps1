[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('x86', 'x64')]
    [string]$Architecture
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) {
    throw 'Visual Studio Installer (vswhere.exe) was not found.'
}

$vs = & $vswhere -latest -products '*' -version '[17.0,18.0)' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if ($LASTEXITCODE -ne 0 -or -not $vs) {
    throw 'Visual Studio 2022 with the C++ x86/x64 build tools is required.'
}
$msbuild = Join-Path $vs 'MSBuild\Current\Bin\MSBuild.exe'
if (-not (Test-Path -LiteralPath $msbuild -PathType Leaf)) {
    throw "MSBuild was not found: $msbuild"
}
$dumpbin = Get-ChildItem -LiteralPath (Join-Path $vs 'VC\Tools\MSVC') -Recurse -File -Filter dumpbin.exe |
    Where-Object { $_.FullName -like '*\Hostx64\x64\dumpbin.exe' } |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName
if (-not $dumpbin) {
    throw 'The x64 host version of dumpbin.exe was not found.'
}

$projectPlatform = if ($Architecture -eq 'x86') { 'Win32' } else { 'x64' }
$solution = Join-Path $root 'SecAuditApp.sln'
$exe = Join-Path $root "$projectPlatform\Release\SecAuditApp.exe"

Write-Host "Building Release|$Architecture with $msbuild"
& $msbuild $solution '/t:Rebuild' '/p:Configuration=Release' "/p:Platform=$Architecture" '/m' '/nologo' '/verbosity:minimal'
if ($LASTEXITCODE -ne 0) {
    throw "MSBuild failed with exit code $LASTEXITCODE."
}
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
    throw "Expected executable was not produced: $exe"
}

# Read the PE machine field independently of dumpbin's display language.
$expectedMachine = if ($Architecture -eq 'x86') { 0x014c } else { 0x8664 }
$stream = [System.IO.File]::OpenRead($exe)
try {
    $reader = [System.IO.BinaryReader]::new($stream)
    try {
        if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5a4d) {
            throw 'Invalid DOS header.'
        }
        $stream.Position = 0x3c
        $peOffset = $reader.ReadUInt32()
        if ($peOffset -lt 64 -or ([long]$peOffset + 6) -gt $stream.Length) {
            throw 'Invalid PE header offset.'
        }
        $stream.Position = $peOffset
        if ($reader.ReadUInt32() -ne 0x00004550) { throw 'Invalid PE signature.' }
        $machine = $reader.ReadUInt16()
        if ($machine -ne $expectedMachine) {
            throw ('Unexpected PE architecture: 0x{0:X4}, expected 0x{1:X4}.' -f $machine, $expectedMachine)
        }
        Write-Host ('Verified PE architecture: 0x{0:X4}' -f $machine)
    }
    finally {
        $reader.Dispose()
    }
}
finally {
    $stream.Dispose()
}

# Check direct imports (including the delay-load list if dumpbin reports one).
$output = @(& $dumpbin /dependents $exe)
if ($LASTEXITCODE -ne 0) {
    throw "dumpbin failed with exit code $LASTEXITCODE."
}
$output | ForEach-Object { Write-Host $_ }
$dependencies = @(foreach ($line in $output) {
    if ($line -match '^\s+([A-Za-z0-9][A-Za-z0-9_.-]*\.(?:dll|drv))\s*$') {
        $Matches[1]
    }
})
if ($dependencies.Count -eq 0 -or $dependencies -notcontains 'KERNEL32.dll') {
    throw 'Could not read the expected dependency list from dumpbin.'
}
$runtimeImports = @($dependencies | Where-Object {
    $_ -match '^(?:vcruntime|msvcp[0-9]|msvcr[0-9]|ucrtbase|api-ms-win-crt-|concrt|vcomp)'
})
if ($runtimeImports.Count -gt 0) {
    throw "Unexpected dynamic C/C++ runtime imports: $($runtimeImports -join ', ')"
}

$artifactDir = Join-Path $root "artifacts\$Architecture"
New-Item -ItemType Directory -Path $artifactDir -Force | Out-Null
$fileName = "SecAuditApp-$Architecture.exe"
$artifactExe = Join-Path $artifactDir $fileName
Copy-Item -LiteralPath $exe -Destination $artifactExe -Force
$hash = (Get-FileHash -LiteralPath $artifactExe -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  $fileName" | Set-Content -LiteralPath (Join-Path $artifactDir 'SHA256SUMS.txt') -Encoding ASCII
$output | Set-Content -LiteralPath (Join-Path $artifactDir 'dependencies.txt') -Encoding UTF8
Write-Host "SHA-256: $hash"
Write-Host "Verified release files: $artifactDir"
