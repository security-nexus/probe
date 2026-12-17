param(
    [switch]$NoAot
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$coreProj = Join-Path $scriptDir "src\probe.Core\probe.Core.csproj"
[xml]$projectXml = Get-Content -LiteralPath $coreProj
$targetFramework = @($projectXml.Project.PropertyGroup | Where-Object { $_.TargetFramework } | ForEach-Object { $_.TargetFramework })[0]

if ([string]::IsNullOrWhiteSpace($targetFramework)) {
    throw "Unable to resolve <TargetFramework> from $coreProj"
}

Write-Host "Building probe.Core ($targetFramework)..." -ForegroundColor Cyan

$buildArgs = @("build", $coreProj, "-c", "Release")

# If we were truly building a native unmanaged dll we'd use /p:PublishAot=true during dotnet publish.
# Here we are just compiling an AOT-compatible managed DLL.
& dotnet @buildArgs

if ($LASTEXITCODE -ne 0) {
    throw "dotnet build failed with exit code $LASTEXITCODE"
}

$outputDir = Join-Path $scriptDir "src\probe.Core\bin\Release\$targetFramework"
$outputDll = Join-Path $outputDir "probe.Core.dll"
$rootDll = Join-Path $scriptDir "probe.Core.dll"

if (Test-Path $outputDll) {
    Write-Host "Build Succeeded!" -ForegroundColor Green
    Copy-Item $outputDll -Destination $rootDll -Force

    $sourceHash = (Get-FileHash -LiteralPath $outputDll).Hash
    $rootHash = (Get-FileHash -LiteralPath $rootDll).Hash
    if ($sourceHash -ne $rootHash) {
        throw "Copied root DLL hash does not match build output. Source=$sourceHash Root=$rootHash"
    }

    $outputDeps = Join-Path $outputDir "probe.Core.deps.json"
    if (Test-Path $outputDeps) {
        Copy-Item $outputDeps -Destination (Join-Path $scriptDir "probe.Core.deps.json") -Force
    }

    Write-Host "Copied verified probe.Core.dll to root." -ForegroundColor Green
} else {
    throw "Build succeeded but the expected DLL was not found at $outputDll"
}
