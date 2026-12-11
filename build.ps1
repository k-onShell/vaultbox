# Builds VaultBox with the C# compiler that ships with Windows. No SDK needed.
param([switch]$Test)
$ErrorActionPreference = 'Stop'

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { throw "C# compiler not found: $csc" }
$bin = Join-Path $PSScriptRoot 'bin'
New-Item -ItemType Directory -Force $bin | Out-Null

$library = @("$PSScriptRoot\src\Vault.cs", "$PSScriptRoot\src\PasswordGenerator.cs")
& $csc /nologo /warnaserror /optimize /out:$bin\vaultbox.exe $library "$PSScriptRoot\src\Program.cs"
if ($LASTEXITCODE) { exit $LASTEXITCODE }
Write-Host "Built $bin\vaultbox.exe"

if ($Test) {
    & $csc /nologo /warnaserror /out:$bin\tests.exe $library "$PSScriptRoot\tests\VaultTests.cs"
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    & $bin\tests.exe
    exit $LASTEXITCODE
}
