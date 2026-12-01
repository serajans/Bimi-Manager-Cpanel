param(
    [string]$OutZip = (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) "bimi-manager-cpanel-v1.0.0.zip")
)
$ErrorActionPreference = "Stop"
$pluginDir = Split-Path -Parent $PSScriptRoot
$rootFolderName = Split-Path -Leaf $pluginDir

# Normalize LF line endings on text assets before packaging for CloudLinux 8.10
$textExts = @('.sh', '.php', '.json', '.conf', '.svg', '.md', '.ps1')
Get-ChildItem -Path $pluginDir -Recurse -File | Where-Object { $textExts -contains $_.Extension.ToLower() } | ForEach-Object {
    $raw = [System.IO.File]::ReadAllText($_.FullName)
    $lf = $raw -replace "`r`n", "`n"
    if ($raw -ne $lf) {
        [System.IO.File]::WriteAllText($_.FullName, $lf, [System.Text.UTF8Encoding]::new($false))
    }
}

if (Test-Path $OutZip) {
    Remove-Item -Force $OutZip
}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::Open($OutZip, [System.IO.Compression.ZipArchiveMode]::Create)
try {
    $files = Get-ChildItem -Path $pluginDir -Recurse -File | Where-Object {
        $_.FullName -notmatch '\\tests(\\|$)' -and $_.Name -ne '.DS_Store'
    }
    foreach ($file in $files) {
        $rel = $file.FullName.Substring($pluginDir.Length).TrimStart('\', '/').Replace('\', '/')
        $entryName = "$rootFolderName/$rel"
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $file.FullName, $entryName, [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
    }
} finally {
    $zip.Dispose()
}
Write-Host "Built $OutZip"
