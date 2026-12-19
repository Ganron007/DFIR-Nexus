#!/usr/bin/env pwsh
<#
.SYNOPSIS
    One-command DFIR-Nexus install for Windows (PowerShell 7+).

.DESCRIPTION
    Verifies Python 3.12+, creates .venv, builds the SPA when needed, installs
    all extras, optionally starts local Elasticsearch, downloads RAG/triage data,
    runs nexus init, and prints an honest READY/OPTIONAL summary.

.PARAMETER NoVenv
    Install into the active interpreter without creating a venv.
.PARAMETER SkipInit
    Install-only mode for CI; skip ES/data/init/doctor onboarding.
.PARAMETER SkipPassword
    Skip the password setup prompt.
.PARAMETER SkipFrontend
    Do not build frontend/dist.
.PARAMETER SkipEs
    Do not probe or auto-start Elasticsearch.
.PARAMETER SkipData
    Do not download RAG or triage baselines.
.PARAMETER WithTools
    Install the pinned Zimmerman .NET 10 tools and Windows forensic tool pack.
.PARAMETER WithCollect
    Install Stage 0 IR collectors (Kansa, UAC, AVML, DFIR-ORC, and related tools).
.PARAMETER NonInteractive
    Never prompt; use environment/default identity and skip password setup.

.EXAMPLE
    .\setup-windows.ps1
.EXAMPLE
    .\setup-windows.ps1 -SkipPassword -SkipInit -SkipFrontend
#>

param(
    [switch]$NoVenv,
    [switch]$SkipInit,
    [switch]$SkipPassword,
    [switch]$SkipFrontend,
    [switch]$SkipEs,
    [switch]$SkipData,
    [switch]$WithTools,
    [switch]$WithCollect,
    [switch]$NonInteractive
)

$ErrorActionPreference = "Stop"
$RepoRoot = $PSScriptRoot
Push-Location $RepoRoot

function Get-EnvValue([string]$Key, [string]$Default = "") {
    $fromProcess = [Environment]::GetEnvironmentVariable($Key)
    if ($fromProcess) { return $fromProcess.Trim() }
    if (Test-Path .env) {
        $line = Get-Content .env | Where-Object { $_ -match "^$Key=" } | Select-Object -Last 1
        if ($line) {
            $value = ($line -split "=", 2)[1].Trim().Trim('"').Trim("'")
            if ($value) { return $value }
        }
    }
    return $Default
}

function Get-ReadinessMark([string]$Status) {
    if ($Status -match '^(ready|configured)') { return "READY" }
    if ($Status -match '^skipped') { return "SKIPPED" }
    return "OPTIONAL"
}

try {
    Write-Host "==> DFIR-Nexus setup (Windows)"
    Write-Host "    Repo: $RepoRoot"

    if (-not (Test-Path .env)) {
        Copy-Item .env.example .env
        Write-Host "    Created .env from .env.example (existing files are never overwritten)"
    } else {
        Write-Host "    Using existing .env"
    }

    $pythonCmd = $null
    foreach ($candidate in @("python3.12", "python3.13", "python3.14", "python3", "python")) {
        if (Get-Command $candidate -ErrorAction SilentlyContinue) {
            $pythonCmd = $candidate
            break
        }
    }
    if (-not $pythonCmd) {
        throw "No Python on PATH. Install Python 3.12+ from https://www.python.org/downloads/ and check 'Add to PATH'."
    }
    $pyVer = & $pythonCmd -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")'
    $pyOk = & $pythonCmd -c 'import sys; print(1 if sys.version_info >= (3,12) else 0)'
    if ($pyOk -ne "1") { throw "Python $pyVer detected via $pythonCmd; DFIR-Nexus needs >= 3.12." }
    Write-Host "    Python $pyVer OK ($pythonCmd)"

    $pythonExe = $pythonCmd
    if (-not $NoVenv) {
        if (Test-Path .venv) {
            Write-Host "    venv already exists at .venv\ (reusing)"
        } else {
            Write-Host "==> Creating venv at .venv\"
            & $pythonCmd -m venv .venv
            if ($LASTEXITCODE -ne 0) { throw "venv creation failed" }
        }
        $pythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
    }

    function Invoke-Nexus {
        & $pythonExe -m nexus @args
    }

    $frontendStatus = "not required"
    if (-not $SkipFrontend -and (Test-Path frontend/package.json)) {
        if (Test-Path frontend/dist/index.html) {
            $frontendStatus = "ready (existing build)"
            Write-Host "    Frontend SPA already built"
        } elseif (Get-Command npm -ErrorAction SilentlyContinue -and (Get-Command node -ErrorAction SilentlyContinue)) {
            $nodeMajor = [int](& node -p 'process.versions.node.split(".")[0]')
            if ($nodeMajor -lt 22) {
                throw "Node.js 22+ is required to build the Examiner Portal (found $(& node --version)). Install Node 22 or use -SkipFrontend."
            }
            Write-Host "==> Building frontend/dist with Node $(& node --version)"
            npm --prefix frontend ci
            if ($LASTEXITCODE -ne 0) { throw "npm ci failed" }
            npm --prefix frontend run build
            if ($LASTEXITCODE -ne 0) { throw "frontend build failed" }
            $frontendStatus = "ready"
        } else {
            $frontendStatus = "optional (Node.js 22+ missing)"
            Write-Warning "Node.js 22+ / npm not found; the Examiner Portal SPA was not built."
            Write-Host "  Install Node 22 from https://nodejs.org/, then run: npm --prefix frontend ci; npm --prefix frontend run build"
            Write-Host "  CLI/MCP use remains available."
        }
    } elseif ($SkipFrontend) {
        $frontendStatus = "skipped"
    }

    Write-Host "==> pip install -e .[all]"
    & $pythonExe -m pip install --upgrade pip
    if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed" }
    & $pythonExe -m pip install -e ".[all]"
    if ($LASTEXITCODE -ne 0) { throw "package install failed" }

    $toolsStatus = "skipped"
    if ($WithTools) {
        $dotnet = Get-Command dotnet -ErrorAction SilentlyContinue
        $dotnet10 = $false
        if ($dotnet) {
            $runtimes = & $dotnet.Source --list-runtimes 2>$null
            $dotnet10 = [bool]($runtimes | Where-Object { $_ -match '^Microsoft\.NETCore\.App 10\.' })
        }
        if (-not $dotnet10) {
            Write-Warning "dotnet --list-runtimes did not show Microsoft.NETCore.App 10.x. Install the .NET 10 runtime so the pinned Zimmerman tools can run."
        }
        Write-Host "==> Installing Windows forensic tools (opt-in -WithTools)"
        $pwshExe = Join-Path $PSHOME "pwsh.exe"
        & $pwshExe -NoProfile -File (Join-Path $RepoRoot "devtools/runbook/zimmerman_net10.ps1") -Install
        if ($LASTEXITCODE -ne 0) { throw "Zimmerman .NET 10 tool install failed" }
        & $pwshExe -NoProfile -File (Join-Path $RepoRoot "tools/fetch-windows-tools.ps1")
        if ($LASTEXITCODE -ne 0) { throw "Windows forensic tool fetch failed" }
        $toolsStatus = "ready"
    }

    $collectStatus = "skipped"
    if ($WithCollect) {
        Write-Host "==> Installing Stage 0 IR collectors (opt-in -WithCollect)"
        $pwshExe = Join-Path $PSHOME "pwsh.exe"
        & $pwshExe -NoProfile -File (Join-Path $RepoRoot "tools/fetch-ir-collect.ps1")
        if ($LASTEXITCODE -ne 0) { throw "Stage 0 IR collector fetch failed" }
        $collectStatus = "ready"
    }

    if (-not $SkipPassword) {
        if ($NonInteractive) {
            Write-Host "    Non-interactive mode: skipping password prompt; run 'nexus config --setup-password' later."
        } else {
            if (-not $env:NEXUS_EXAMINER) {
                $defaultUser = $env:USERNAME
                $examiner = Read-Host "    Examiner name (Enter to use OS username '$defaultUser')"
                if ($examiner) { Invoke-Nexus config --examiner $examiner }
            }
            Write-Host ""
            Write-Host "==> Set the approval password now (required for nexus approve)."
            Write-Host "    You can skip with Ctrl-C and run 'nexus config --setup-password' later."
            try { Invoke-Nexus config --setup-password } catch { Write-Host "    Skipped." }
        }
    }

    if ($SkipInit) {
        Write-Host ""
        Write-Host "==> Install complete (-SkipInit). Run 'nexus doctor' when ready."
        return
    }

    function Test-EsReady {
        & $pythonExe -c 'from nexus.langgraph.case_index import elasticsearch_ready; raise SystemExit(0 if elasticsearch_ready() else 1)' *> $null
        return $LASTEXITCODE -eq 0
    }

    $esStatus = "skipped"
    if (-not $SkipEs) {
        $esUrl = Get-EnvValue "NEXUS_ES_URL" "http://127.0.0.1:9200"
        $env:NEXUS_ES_URL = $esUrl
        if (-not (Select-String -Path .env -Pattern '^NEXUS_ES_URL=' -Quiet)) {
            Invoke-Nexus config env "NEXUS_ES_URL=$esUrl" | Out-Null
        }
        if (Test-EsReady) {
            $esStatus = "ready ($esUrl)"
            Write-Host "    Elasticsearch reachable at $esUrl"
        } elseif (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
            $esStatus = "optional (Docker unavailable)"
            Write-Warning "Elasticsearch is unreachable and Docker is unavailable. Start Elasticsearch 9.6.0 and set NEXUS_ES_URL, or use -SkipEs."
        } else {
            docker info *> $null
            if ($LASTEXITCODE -ne 0) {
                $esStatus = "optional (Docker daemon unavailable)"
                Write-Warning "Docker is installed but its daemon is unavailable; start Docker Desktop or use -SkipEs."
            } else {
                $uri = [uri]$esUrl
                if ($uri.Scheme -ne "http" -or $uri.Host -notin @("127.0.0.1", "localhost")) {
                    $esStatus = "optional (custom endpoint unreachable)"
                    Write-Warning "Elasticsearch at $esUrl is unreachable; not auto-starting a local container for a custom endpoint."
                } else {
                    $esPort = Get-EnvValue "NEXUS_ES_PORT" ""
                    if (-not $esPort) {
                        $esPort = if ($uri.IsDefaultPort) { "9200" } else { [string]$uri.Port }
                    }
                    docker container inspect nexus-es *> $null
                    if ($LASTEXITCODE -eq 0) {
                        Write-Host "    Starting existing nexus-es container"
                        docker start nexus-es | Out-Null
                    } else {
                        Write-Host "==> Creating nexus-es (Elasticsearch 9.6.0, persistent nexus-es-data volume)"
                        docker run -d --name nexus-es --restart unless-stopped -p "127.0.0.1:${esPort}:9200" `
                            -e discovery.type=single-node -e xpack.security.enabled=false `
                            -e ES_JAVA_OPTS="-Xms1g -Xmx1g" `
                            -v nexus-es-data:/usr/share/elasticsearch/data `
                            docker.elastic.co/elasticsearch/elasticsearch:9.6.0 | Out-Null
                    }
                    for ($i = 0; $i -lt 60; $i++) {
                        if (Test-EsReady) {
                            $esStatus = "ready ($esUrl)"
                            Write-Host "    Elasticsearch ready at $esUrl"
                            break
                        }
                        Start-Sleep -Seconds 2
                    }
                    if ($esStatus -eq "skipped") {
                        $esStatus = "optional (not ready after 120s)"
                        Write-Warning "nexus-es did not become ready. Check: docker logs nexus-es"
                    }
                }
            }
        }
    }

    $ragStatus = "skipped"
    $triageStatus = "skipped"
    if (-not $SkipData) {
        $dataRoot = & $pythonExe -c 'from nexus.config import settings; print(settings.data_root)'
        $ragDir = Join-Path $dataRoot "rag/chroma"
        if ((Test-Path $ragDir) -and (Get-ChildItem $ragDir -Force | Select-Object -First 1)) {
            $ragStatus = "ready"
            Write-Host "    RAG index already present"
        } else {
            Invoke-Nexus data download-rag
            if ($LASTEXITCODE -eq 0) { $ragStatus = "ready" } else {
                $ragStatus = "optional (download failed/offline)"
                Write-Warning "RAG download failed; retry later with 'nexus data download-rag'."
            }
        }
        $triageDir = Join-Path $dataRoot "triage"
        if ((Test-Path $triageDir) -and (Get-ChildItem $triageDir -Force | Select-Object -First 1)) {
            $triageStatus = "ready"
            Write-Host "    Triage baselines already present"
        } else {
            Invoke-Nexus data download-triage
            if ($LASTEXITCODE -eq 0) { $triageStatus = "ready" } else {
                $triageStatus = "optional (download failed/offline)"
                Write-Warning "Triage download failed; retry later with 'nexus data download-triage'."
            }
        }
    }

    Write-Host ""
    Invoke-Nexus init
    $doctorOutput = Invoke-Nexus doctor --health-url skip 2>&1
    $doctorRC = $LASTEXITCODE
    $doctorOutput | ForEach-Object { Write-Host $_ }

    $llmStatus = "optional (no NEXUS_LLM_API_KEY)"
    if (Get-EnvValue "NEXUS_LLM_API_KEY") { $llmStatus = "configured" }

    Write-Host ""
    Write-Host "==> Readiness summary"
    Write-Host "  [READY] Python package + CLI"
    Write-Host "  [$(Get-ReadinessMark $frontendStatus)] Examiner Portal SPA: $frontendStatus"
    Write-Host "  [$(Get-ReadinessMark $esStatus)] Elasticsearch: $esStatus"
    Write-Host "  [$(Get-ReadinessMark $ragStatus)] RAG index: $ragStatus"
    Write-Host "  [$(Get-ReadinessMark $triageStatus)] Triage baselines: $triageStatus"
    Write-Host "  [$(Get-ReadinessMark $llmStatus)] LLM: $llmStatus"
    Write-Host "  [$(Get-ReadinessMark $toolsStatus)] Windows N2 forensic tools: $toolsStatus"
    if (-not $WithTools) {
        Write-Host "      pwsh -File devtools/runbook/zimmerman_net10.ps1 -Install"
        Write-Host "      pwsh -File tools/fetch-windows-tools.ps1"
    }
    Write-Host "  [$(Get-ReadinessMark $collectStatus)] Stage 0 IR collectors: $collectStatus"
    if (-not $WithCollect) {
        Write-Host "      pwsh -File tools/fetch-ir-collect.ps1"
    }
    Write-Host "  [MANUAL] KAPE is operator-staged only: tools/windows/kape/"
    Write-Host "  [OPTIONAL] Multi-machine SIFT / MCP client wiring:"
    Write-Host "      nexus sift setup"
    Write-Host "      nexus setup client"
    Write-Host "  [INFO] nexus doctor exit code: $doctorRC (missing optional tools are reported, not hidden)"
    Write-Host ""
    Write-Host "==> Done. Start the server with:"
    Write-Host "      nexus serve                       # stdio mode"
    Write-Host "      nexus serve --http --port 4508    # HTTP mode + Examiner Portal"
} finally {
    Pop-Location
}
