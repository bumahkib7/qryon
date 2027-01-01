# Run with powershell -NoProfile -File tests/windows-cargo-fallback.ps1
# Load the installer functions without downloading anything or updating PATH.
$source = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $PSScriptRoot '../install.ps1')
$parts = $source -split '(?m)^# Main\s*$', 2
if ($parts.Count -ne 2) { throw 'Could not isolate installer functions' }
. ([scriptblock]::Create($parts[0]))

$installDir = Join-Path $PSScriptRoot 'example user/.local/bin'
function cargo {
    $script:cargoArgs = $args
    $script:LASTEXITCODE = $script:exitCode
}

$exitCode = 0
Install-FromSource
$index = [array]::IndexOf($cargoArgs, '--root')
if ($index -lt 0 -or (Join-Path $cargoArgs[$index + 1] 'bin') -ne $installDir) {
    throw 'Cargo must install into the directory checked by Test-Installation'
}

$exitCode = 101
try {
    Install-FromSource
} catch {
    if ($_.Exception.Message -notmatch '101') { throw }
    Write-Host 'Cargo destination and failure handling passed'
    exit 0
}
throw 'A failed Cargo build was reported as successful'
