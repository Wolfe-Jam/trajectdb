# TrajectDB installer for Windows (x86_64)
#
# Downloads trajectdb-<tag>-windows-amd64.zip and its .sha256 file from a release, checks the
# archive with Get-FileHash before extracting it, runs the extracted trajectdb.exe --version,
# and only then copies trajectdb.exe to the install directory. A download, checksum or
# --version failure stops the script before anything is installed.
# The script does not change PATH; it prints the command that adds the install directory.
#
# Usage, in Windows PowerShell 5.1 or PowerShell 7:
#   $env:TRAJECTDB_VERSION = '<tag>'
#   irm "https://raw.githubusercontent.com/future-agi/trajectdb/$env:TRAJECTDB_VERSION/scripts/install.ps1" | iex
#
# From a checkout:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1
#   $env:TRAJECTDB_BUILD_LOCAL = '1'; powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1
#
# Environment variables (the names scripts/install.sh uses):
#   TRAJECTDB_VERSION            Release tag. Default: v1.13.2, the same default as install.sh;
#                                the tag must list a windows-amd64 archive among its assets.
#   TRAJECTDB_REPO               GitHub owner/repository. Default: future-agi/trajectdb.
#   TRAJECTDB_DOWNLOAD_BASE_URL  URL of the directory holding the release assets, https:// or
#                                file://. Default: https://github.com/<repo>/releases/download/<tag>
#   INSTALL_DIR                  Install directory. Default: %LOCALAPPDATA%\Programs\trajectdb
#   TRAJECTDB_BUILD_LOCAL        1 = build from the checkout in the current directory with cargo
#                                instead of downloading a release.
#
# This script does not install TrajectDB Studio (install.sh --with-studio).

& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    if ($PSVersionTable.PSVersion.Major -lt 5) {
        throw "install.ps1 needs PowerShell 5.1 or later (found $($PSVersionTable.PSVersion))."
    }
    Set-StrictMode -Version 2.0

    if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
        throw 'install.ps1 installs the Windows build. On Linux or macOS use scripts/install.sh.'
    }

    function Get-EnvOrDefault([string]$Name, [string]$Default) {
        $value = [System.Environment]::GetEnvironmentVariable($Name)
        if ([string]::IsNullOrWhiteSpace($value)) {
            return $Default
        }
        return $value.Trim()
    }

    $Version = Get-EnvOrDefault 'TRAJECTDB_VERSION' 'v1.13.2'
    $Repo = Get-EnvOrDefault 'TRAJECTDB_REPO' 'future-agi/trajectdb'
    if ($Version -notmatch '^[A-Za-z0-9._+-]+$') {
        throw "TRAJECTDB_VERSION is not a release tag: '$Version'"
    }
    if ($Repo -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$') {
        throw "TRAJECTDB_REPO must be <owner>/<repository>, got '$Repo'"
    }

    $InstallDir = Get-EnvOrDefault 'INSTALL_DIR' ''
    if ($InstallDir -eq '') {
        $localAppData = [System.Environment]::GetEnvironmentVariable('LOCALAPPDATA')
        if ([string]::IsNullOrWhiteSpace($localAppData)) {
            throw 'LOCALAPPDATA is not set; set INSTALL_DIR to the directory to install into.'
        }
        $InstallDir = Join-Path $localAppData 'Programs\trajectdb'
    }
    $InstallDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir)

    # Same platform check as install.sh: prebuilt Windows binaries exist for x86_64 only.
    # PROCESSOR_ARCHITEW6432 holds the OS architecture when a 32-bit PowerShell runs on 64-bit Windows.
    $arch = [System.Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITEW6432')
    if ([string]::IsNullOrEmpty($arch)) {
        $arch = [System.Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITECTURE')
    }
    if ($arch -ne 'AMD64') {
        throw ("Prebuilt Windows binaries support windows-amd64 (got $arch). " +
            'Build locally with: cargo build --locked --release --bin trajectdb')
    }
    $Platform = 'windows-amd64'

    $BaseUrl = Get-EnvOrDefault 'TRAJECTDB_DOWNLOAD_BASE_URL' "https://github.com/$Repo/releases/download/$Version"
    $BaseUrl = $BaseUrl.TrimEnd('/')

    if ($PSVersionTable.PSVersion.Major -lt 6) {
        # Windows PowerShell 5.1 may not offer TLS 1.2 by default; GitHub requires it.
        $tls12 = [System.Net.SecurityProtocolType]::Tls12
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor $tls12
    }

    function Install-Binary([string]$Source) {
        # Run the new binary where it is before copying it, so a binary that does not start
        # never replaces a working trajectdb.exe in the install directory.
        # Native commands: read the exit code instead of letting stderr text stop the script.
        $ErrorActionPreference = 'Continue'
        $versionText = & $Source --version
        $code = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        if ($code -ne 0) {
            $hint = ''
            if ($code -eq -1073741515) {
                # 0xC0000135, STATUS_DLL_NOT_FOUND
                $hint = ' Windows could not load a DLL that trajectdb.exe needs. Install the Microsoft Visual C++ Redistributable (x64) and run the installer again.'
            }
            throw "$Source --version exited with code $code; nothing was installed.$hint"
        }
        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        $dest = Join-Path $InstallDir 'trajectdb.exe'
        Copy-Item -LiteralPath $Source -Destination $dest -Force
        Write-Host "==> Installed $dest ($(@($versionText) -join ' '))"
        return $dest
    }

    function Get-Asset([string]$Name, [string]$Destination) {
        $source = "$BaseUrl/$Name"
        $uri = $null
        if (-not [System.Uri]::TryCreate($source, [System.UriKind]::Absolute, [ref]$uri)) {
            throw "TRAJECTDB_DOWNLOAD_BASE_URL is not an absolute URL: $BaseUrl"
        }
        try {
            if ($uri.IsFile) {
                Copy-Item -LiteralPath $uri.LocalPath -Destination $Destination
            } elseif ($uri.Scheme -eq 'https') {
                Invoke-WebRequest -Uri $source -OutFile $Destination -UseBasicParsing
            } else {
                throw "Only https:// and file:// download URLs are accepted, got $($uri.Scheme)://"
            }
        } catch {
            throw "Could not fetch $source. Check that release $Version lists $Name among its assets. $($_.Exception.Message)"
        }
    }

    # Local source build when requested, as in install.sh.
    $here = (Get-Location).ProviderPath
    $cargoToml = Join-Path $here 'Cargo.toml'
    $buildLocal = (Get-EnvOrDefault 'TRAJECTDB_BUILD_LOCAL' '0') -eq '1'
    if ($buildLocal -and (Test-Path -LiteralPath $cargoToml -PathType Leaf) -and
        (Select-String -LiteralPath $cargoToml -SimpleMatch 'name = "trajectdb"' -Quiet)) {
        Write-Host '==> Building TrajectDB from local source (--locked --release)...'
        $ErrorActionPreference = 'Continue'
        & cargo build --locked --release --bin trajectdb
        $code = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        if ($code -ne 0) {
            throw "cargo build exited with code $code"
        }
        $dest = Install-Binary (Join-Path $here 'target\release\trajectdb.exe')
    } else {
        $Archive = "trajectdb-$Version-$Platform.zip"
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('trajectdb-install-' + [System.Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmp | Out-Null
        try {
            $zipPath = Join-Path $tmp $Archive
            $sumPath = Join-Path $tmp "$Archive.sha256"

            Write-Host "==> Downloading TrajectDB $Version for $Platform..."
            Get-Asset $Archive $zipPath
            Get-Asset "$Archive.sha256" $sumPath

            Write-Host '==> Verifying SHA-256 checksum...'
            $lines = @(Get-Content -LiteralPath $sumPath | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            if ($lines.Count -ne 1) {
                throw "$Archive.sha256 must hold one line, found $($lines.Count)."
            }
            # release.yml writes "<64 hex digits><two spaces><archive name>"; accept the '*'
            # binary-mode marker as well, and require the line to name this archive.
            $line = [regex]::Match([string]$lines[0], '^([0-9A-Fa-f]{64}) [ *](\S.*)$')
            if (-not $line.Success) {
                throw "$Archive.sha256 is not in '<sha256>  <file name>' form."
            }
            $expected = $line.Groups[1].Value.ToLowerInvariant()
            $named = $line.Groups[2].Value.Trim()
            if ($named -cne $Archive) {
                throw "$Archive.sha256 names '$named', not '$Archive'."
            }
            $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $zipPath).Hash.ToLowerInvariant()
            if ($actual -ne $expected) {
                throw "Checksum mismatch for ${Archive}: expected=$expected actual=$actual"
            }

            $extractDir = Join-Path $tmp 'extract'
            Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force
            $exe = Join-Path $extractDir 'trajectdb.exe'
            if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
                throw "$Archive does not hold trajectdb.exe at its root."
            }
            $dest = Install-Binary $exe
        } finally {
            Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    Write-Host ''
    Write-Host "TrajectDB installed to $dest"

    $onPath = $false
    $userPath = [System.Environment]::GetEnvironmentVariable('Path', 'User')
    foreach ($entry in (([string]$userPath + ';' + [string]$env:Path) -split ';')) {
        if ($entry.Trim().TrimEnd('\') -ieq $InstallDir.TrimEnd('\')) {
            $onPath = $true
        }
    }
    if (-not $onPath) {
        $quoted = $InstallDir.Replace("'", "''")
        Write-Host "$InstallDir is not on PATH. This script does not change PATH. To add it for your user, run:"
        Write-Host ('  [Environment]::SetEnvironmentVariable(''Path'', [Environment]::GetEnvironmentVariable(''Path'', ''User'') + '';' + $quoted + ''', ''User'')')
        Write-Host 'Then open a new terminal. For the current session only, run:'
        Write-Host ('  $env:Path += '';' + $quoted + '''')
    }
    Write-Host 'Quick start:'
    Write-Host ('  & ''' + $dest.Replace("'", "''") + ''' serve --data .\tdb_data --bind 127.0.0.1:4318 --pg-bind 127.0.0.1:5432 --clickhouse-tcp-port 9000')
}
