$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$pluginRoot = Split-Path -Parent $PSScriptRoot
$version = '1.0.1'
$slug = 'nordware'

$distDir = Join-Path $pluginRoot 'dist'
$siteDownloadsDir = 'f:\Nordwright workplace main\output\websites\nordwright-2.0\public\downloads'

New-Item -ItemType Directory -Force -Path $distDir | Out-Null
New-Item -ItemType Directory -Force -Path $siteDownloadsDir | Out-Null

$versionedZip = Join-Path $distDir "$slug-$version.zip"
$latestZip = Join-Path $distDir "$slug.zip"
$siteZip = Join-Path $siteDownloadsDir "$slug.zip"

if (Test-Path $versionedZip) {
    Remove-Item $versionedZip -Force
}

$excludedDirs = @('scripts', 'dist', '.git', '.github', '.wordpress-org', 'node_modules')
$excludedFiles = @('.DS_Store', 'Thumbs.db', '.gitignore', '.gitattributes', '.distignore', 'README.md')

$files = Get-ChildItem -Path $pluginRoot -Recurse -File | Where-Object {
    $rel = $_.FullName.Substring($pluginRoot.Length).TrimStart('\', '/')
    $segments = $rel -split '[\\/]'
    if ($excludedDirs -contains $segments[0]) {
        return $false
    }
    if ($excludedFiles -contains $_.Name) {
        return $false
    }
    return $true
} | Sort-Object FullName

$zip = [System.IO.Compression.ZipFile]::Open($versionedZip, [System.IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($file in $files) {
        $rel = $file.FullName.Substring($pluginRoot.Length).TrimStart('\', '/')
        $posixEntry = "$slug/" + ($rel -replace '\\', '/')
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $zip,
            $file.FullName,
            $posixEntry,
            [System.IO.Compression.CompressionLevel]::Optimal
        ) | Out-Null
    }
}
finally {
    $zip.Dispose()
}

Copy-Item -Path $versionedZip -Destination $latestZip -Force
Copy-Item -Path $versionedZip -Destination $siteZip -Force

$sizeKb = [Math]::Round((Get-Item $versionedZip).Length / 1KB, 2)
Write-Host "Built POSIX ZIP ($($files.Count) files, $sizeKb KB):"
Write-Host "  - $versionedZip"
Write-Host "  - $latestZip"
Write-Host "  - $siteZip"
