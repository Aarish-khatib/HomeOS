$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$moduleRoot = $repoRoot
$goCommand = Get-Command go -ErrorAction SilentlyContinue
if (-not $goCommand) {
    $stagedGo = Join-Path $env:TEMP 'homeos-go1.27.4/go/bin/go.exe'
    if (-not (Test-Path -LiteralPath $stagedGo)) {
        throw 'Go 1.27.4 is required. Stage it from the official release with a verified SHA-256 first.'
    }
    $goExe = $stagedGo
} else {
    $goExe = $goCommand.Source
}
$version = (& $goExe version).Trim()
if ($version -ne 'go version go1.27.4 windows/amd64') {
    throw "Expected Go 1.27.4 windows/amd64, got: $version"
}

$distRoot = Join-Path $repoRoot 'dist/windows-amd64'
$stage = Join-Path $env:TEMP ('homeos-worker-win-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $stage
$null = New-Item -ItemType Directory -Path $distRoot -Force
try {
    Push-Location $moduleRoot
    try {
        $env:GOOS = 'windows'
        $env:GOARCH = 'amd64'
        $env:CGO_ENABLED = '0'
        & $goExe build -trimpath -buildvcs=false -o (Join-Path $stage 'homeos-worker.exe') ./cmd/homeos-worker
        if ($LASTEXITCODE -ne 0) { throw 'Windows worker build failed.' }
    } finally {
        Pop-Location
        Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
    }

    $readme = @'
HomeOS Windows worker (amd64)

This is a foreground, per-user worker for the five fixed HomeOS text jobs.
It does not install a Windows service, configure autostart, elevate, execute
commands, or access host files. Minecraft worker jobs are not supported here.

Use the same signed-in Windows account for pairing and running. Run:

  .\homeos-worker.exe pair --coordinator https://homeos.example.net --worker-id office-windows-1 --label "Office Windows"
  .\homeos-worker.exe run

Pairing reads the one-time code from stdin. The private key is protected with
DPAPI CurrentUser and stored under %LOCALAPPDATA%\HomeOS\worker. Ctrl+C stops
the foreground worker. It runs below normal CPU priority; CPU, memory, and
battery admission readings stay local.

To tighten local admission thresholds, create resource-limits.json under
%LOCALAPPDATA%\HomeOS\worker and restrict its ACL to the current Windows user.
See the HomeOS WORKER-AGENT documentation for accepted JSON fields and ranges.
'@
    [IO.File]::WriteAllText((Join-Path $stage 'README.txt'), $readme, [Text.UTF8Encoding]::new($false))
    $zipPath = Join-Path $distRoot 'homeos-worker-windows-amd64-v0.1.4.zip'
    if ((Test-Path -LiteralPath $zipPath) -or (Test-Path -LiteralPath "$zipPath.sha256")) {
        throw "Refusing to replace an existing Windows worker release artifact in $distRoot"
    }
    Add-Type -AssemblyName System.IO.Compression
    $zipStream = [IO.File]::Open($zipPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $archiveWriter = [IO.Compression.ZipArchive]::new($zipStream, [IO.Compression.ZipArchiveMode]::Create, $false)
    try {
        foreach ($source in (Get-ChildItem -LiteralPath $stage -File | Sort-Object Name)) {
            $entry = $archiveWriter.CreateEntry($source.Name, [IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = [DateTimeOffset]::new(2000, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
            $entryStream = $entry.Open()
            try {
                $inputStream = [IO.File]::OpenRead($source.FullName)
                try { $inputStream.CopyTo($entryStream) } finally { $inputStream.Dispose() }
            } finally {
                $entryStream.Dispose()
            }
        }
    } finally {
        $archiveWriter.Dispose()
        $zipStream.Dispose()
    }
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zipPath).Hash.ToLowerInvariant()
    $zipName = Split-Path -Leaf $zipPath
    [IO.File]::WriteAllText("$zipPath.sha256", "$hash  $zipName`n", [Text.UTF8Encoding]::new($false))
    $archive = [IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        $names = @($archive.Entries | ForEach-Object FullName | Sort-Object)
        $expected = @('README.txt', 'homeos-worker.exe')
        if (Compare-Object $expected $names) { throw "Unexpected Windows worker archive entries: $($names -join ', ')" }
    } finally {
        $archive.Dispose()
    }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $zipPath).Hash.ToLowerInvariant() -ne $hash) {
        throw 'Windows worker archive checksum did not reproduce.'
    }
    Write-Output "Created $zipPath"
    Write-Output "SHA-256 $hash"
} finally {
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
}
