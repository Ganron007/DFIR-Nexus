#!/usr/bin/env bash
#
# setup-linux.sh — one-command DFIR-Nexus install for Linux (SIFT, REMnux,
# any Debian/RHEL/Arch derivative).
#
# Existing flags remain supported: --no-venv, --skip-init, --skip-password.
# New flags: --skip-frontend, --skip-es, --skip-data, --non-interactive, --with-tools.

set -euo pipefail

NO_VENV=false
SKIP_INIT=false
SKIP_PASSWORD=false
SKIP_FRONTEND=false
SKIP_ES=false
SKIP_DATA=false
NON_INTERACTIVE=false
WITH_TOOLS=false

for arg in "$@"; do
    case "$arg" in
        --no-venv) NO_VENV=true ;;
        --skip-init) SKIP_INIT=true ;;
        --skip-password) SKIP_PASSWORD=true ;;
        --skip-frontend) SKIP_FRONTEND=true ;;
        --skip-es) SKIP_ES=true ;;
        --skip-data) SKIP_DATA=true ;;
        --non-interactive) NON_INTERACTIVE=true ;;
        --with-tools) WITH_TOOLS=true ;;
        -h|--help)
            sed -n '2,18p' "$0"
            exit 0
            ;;
    esac
done

REPO_ROOT=$(cd "$(dirname "$0")" && pwd)
pushd "$REPO_ROOT" >/dev/null || exit 1
cleanup() { popd >/dev/null 2>&1 || true; }
trap cleanup EXIT

echo "==> DFIR-Nexus setup (Linux)"
echo "    Repo: $REPO_ROOT"

# 1. Non-destructive environment template.
if [ ! -f .env ]; then
    cp .env.example .env
    echo "    Created .env from .env.example (existing files are never overwritten)"
else
    echo "    Using existing .env"
fi

# 2. Python version.
PY_BIN="${PYTHON:-python3}"
if ! command -v "$PY_BIN" >/dev/null 2>&1; then
    echo "ERROR: python3 not found. Install Python 3.12+ first."
    exit 1
fi
PY_VER=$("$PY_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
if [ "$("$PY_BIN" -c 'import sys; print(1 if sys.version_info >= (3,12) else 0)')" != "1" ]; then
    echo "ERROR: Python $PY_VER detected; DFIR-Nexus needs >= 3.12."
    exit 1
fi
echo "    Python $PY_VER OK"

# 3. Venv.
if ! $NO_VENV; then
    if [ -d .venv ]; then
        echo "    venv already exists at .venv/ (reusing)"
    else
        echo "==> Creating venv at .venv/"
        "$PY_BIN" -m venv .venv
    fi
    # shellcheck disable=SC1091
    . .venv/bin/activate
fi
NEXUS_PYTHON=$(command -v python || true)
[ -n "$NEXUS_PYTHON" ] || NEXUS_PYTHON="$PY_BIN"

nexus_cmd() { "$NEXUS_PYTHON" -m nexus "$@"; }

read_env_value() {
    "$NEXUS_PYTHON" - "$1" "${2:-}" <<'PY'
import os
import sys
from pathlib import Path

key, default = sys.argv[1], sys.argv[2]
value = os.environ.get(key, "").strip()
if not value and Path(".env").is_file():
    for line in Path(".env").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith(f"{key}="):
            value = line.partition("=")[2].strip().strip('"').strip("'")
            break
print(value or default)
PY
}

# 4. Frontend SPA (source checkouts only).
FRONTEND_STATUS="not required"
if ! $SKIP_FRONTEND && [ -f frontend/package.json ]; then
    if [ -f frontend/dist/index.html ]; then
        FRONTEND_STATUS="ready (existing build)"
        echo "    Frontend SPA already built"
    elif command -v npm >/dev/null 2>&1 && command -v node >/dev/null 2>&1; then
        NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]')
        if [ "$NODE_MAJOR" -lt 22 ]; then
            echo "ERROR: Node.js 22+ is required to build the Examiner Portal (found $(node --version))."
            echo "  Install Node 22 from https://nodejs.org/ or use --skip-frontend for CLI-only use."
            exit 1
        fi
        echo "==> Building frontend/dist with Node $(node --version)"
        npm --prefix frontend ci
        npm --prefix frontend run build
        FRONTEND_STATUS="ready"
    else
        FRONTEND_STATUS="optional (Node.js 22+ missing)"
        echo "WARNING: Node.js 22+ / npm not found; the Examiner Portal SPA was not built."
        echo "  Install Node 22 from https://nodejs.org/, then run: npm --prefix frontend ci && npm --prefix frontend run build"
        echo "  CLI/MCP use remains available."
    fi
elif $SKIP_FRONTEND; then
    FRONTEND_STATUS="skipped"
fi

# 5. Install.
echo "==> pip install -e .[all]"
"$NEXUS_PYTHON" -m pip install --upgrade pip
"$NEXUS_PYTHON" -m pip install -e ".[all]"

TOOLS_STATUS="skipped"
if $WITH_TOOLS; then
    if [ -f tools/fetch-linux-tools.sh ]; then
        echo "==> Installing Linux/SIFT forensic tool pack (opt-in --with-tools)"
        bash tools/fetch-linux-tools.sh
        TOOLS_STATUS="ready"
    else
        TOOLS_STATUS="optional (tools/fetch-linux-tools.sh missing)"
        echo "WARNING: tools/fetch-linux-tools.sh is missing; external forensic tools remain manual."
    fi
fi

# 6. Examiner + password (legacy behavior retained).
if ! $SKIP_PASSWORD; then
    if $NON_INTERACTIVE; then
        echo "    Non-interactive mode: skipping password prompt; run 'nexus config --setup-password' later."
    else
        if [ -z "${NEXUS_EXAMINER:-}" ]; then
            read -rp "    Examiner name (Enter to use OS username '$(whoami)'): " EXAMINER_INPUT
            if [ -n "$EXAMINER_INPUT" ]; then
                nexus_cmd config --examiner "$EXAMINER_INPUT"
            fi
        fi
        echo ""
        echo "==> Set the approval password now (required for nexus approve)."
        echo "    You can skip with Ctrl-C and run 'nexus config --setup-password' later."
        nexus_cmd config --setup-password || true
    fi
fi

# --skip-init historically meant install-only for CI. Keep that contract.
if $SKIP_INIT; then
    echo ""
    echo "==> Install complete (--skip-init). Run 'nexus doctor' when ready."
    exit 0
fi

# 7. Elasticsearch reachability + safe local auto-provisioning.
es_ready() {
    "$NEXUS_PYTHON" -c 'from nexus.langgraph.case_index import elasticsearch_ready; raise SystemExit(0 if elasticsearch_ready() else 1)' >/dev/null 2>&1
}

ES_STATUS="skipped"
if ! $SKIP_ES; then
    ES_URL=$(read_env_value NEXUS_ES_URL "http://127.0.0.1:9200")
    export NEXUS_ES_URL="$ES_URL"
    if ! grep -q '^NEXUS_ES_URL=' .env; then
        nexus_cmd config env "NEXUS_ES_URL=$ES_URL" >/dev/null
    fi
    if es_ready; then
        ES_STATUS="ready ($ES_URL)"
        echo "    Elasticsearch reachable at $ES_URL"
    elif ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
        ES_STATUS="optional (Docker unavailable)"
        echo "WARNING: Elasticsearch is unreachable and Docker is unavailable."
        echo "  Start Elasticsearch 9.6.0 and set NEXUS_ES_URL, or use --skip-es."
    else
        case "$ES_URL" in
            http://127.0.0.1:*|http://localhost:*) ;;
            *)
                ES_STATUS="optional (custom endpoint unreachable)"
                echo "WARNING: Elasticsearch at $ES_URL is unreachable; not auto-starting a local container for a custom endpoint."
                ;;
        esac
        if [ "$ES_STATUS" = "skipped" ]; then
            ES_PORT=$(read_env_value NEXUS_ES_PORT "")
            if [ -z "$ES_PORT" ]; then
                ES_PORT=$("$NEXUS_PYTHON" - "$ES_URL" <<'PY'
import sys
from urllib.parse import urlparse
print(urlparse(sys.argv[1]).port or 9200)
PY
)
            fi
            if [ -r /proc/sys/vm/max_map_count ]; then
                MAX_MAP_COUNT=$(cat /proc/sys/vm/max_map_count 2>/dev/null || echo 0)
                if [ "$MAX_MAP_COUNT" -lt 262144 ]; then
                    echo "WARNING: vm.max_map_count is $MAX_MAP_COUNT (< 262144); Elasticsearch 9.6.0 may fail to start."
                    echo "  Fix now: sudo sysctl -w vm.max_map_count=262144"
                    echo "  Persist: echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-elasticsearch.conf"
                fi
            fi
            if docker container inspect nexus-es >/dev/null 2>&1; then
                echo "    Starting existing nexus-es container"
                docker start nexus-es >/dev/null || true
            else
                echo "==> Creating nexus-es (Elasticsearch 9.6.0, persistent nexus-es-data volume)"
                docker run -d --name nexus-es --restart unless-stopped -p "127.0.0.1:${ES_PORT}:9200" \
                    -e discovery.type=single-node -e xpack.security.enabled=false \
                    -e ES_JAVA_OPTS="-Xms1g -Xmx1g" \
                    -v nexus-es-data:/usr/share/elasticsearch/data \
                    docker.elastic.co/elasticsearch/elasticsearch:9.6.0 || true
            fi
            for ((i=0; i<60; i++)); do
                if es_ready; then
                    ES_STATUS="ready ($ES_URL)"
                    echo "    Elasticsearch ready at $ES_URL"
                    break
                fi
                sleep 2
            done
            if [ "$ES_STATUS" = "skipped" ]; then
                ES_STATUS="optional (not ready after 120s)"
                echo "WARNING: nexus-es did not become ready. Check: docker logs nexus-es"
            fi
        fi
    fi
fi

# 8. RAG + triage baselines.
RAG_STATUS="skipped"
TRIAGE_STATUS="skipped"
if ! $SKIP_DATA; then
    DATA_ROOT=$("$NEXUS_PYTHON" -c 'from nexus.config import settings; print(settings.data_root)')
    if [ -d "$DATA_ROOT/rag/chroma" ] && [ -n "$(ls -A "$DATA_ROOT/rag/chroma" 2>/dev/null)" ]; then
        RAG_STATUS="ready"
        echo "    RAG index already present"
    elif nexus_cmd data download-rag; then
        RAG_STATUS="ready"
    else
        RAG_STATUS="optional (download failed/offline)"
        echo "WARNING: RAG download failed; retry later with 'nexus data download-rag'."
    fi
    if [ -d "$DATA_ROOT/triage" ] && [ -n "$(ls -A "$DATA_ROOT/triage" 2>/dev/null)" ]; then
        TRIAGE_STATUS="ready"
        echo "    Triage baselines already present"
    elif nexus_cmd data download-triage; then
        TRIAGE_STATUS="ready"
    else
        TRIAGE_STATUS="optional (download failed/offline)"
        echo "WARNING: triage download failed; retry later with 'nexus data download-triage'."
    fi
fi

# 9. Quickstart + doctor.
echo ""
nexus_cmd init
DOCTOR_RC=0
DOCTOR_OUTPUT=$(nexus_cmd doctor --health-url skip 2>&1) || DOCTOR_RC=$?
printf '%s\n' "$DOCTOR_OUTPUT"

LLM_STATUS="optional (no NEXUS_LLM_API_KEY)"
if [ -n "$(read_env_value NEXUS_LLM_API_KEY "")" ]; then
    LLM_STATUS="configured"
fi

readiness_mark() {
    case "$1" in
        ready*|configured*) echo "READY" ;;
        skipped*) echo "SKIPPED" ;;
        *) echo "OPTIONAL" ;;
    esac
}

echo ""
echo "==> Readiness summary"
echo "  [READY] Python package + CLI"
echo "  [$(readiness_mark "$FRONTEND_STATUS")] Examiner Portal SPA: $FRONTEND_STATUS"
echo "  [$(readiness_mark "$ES_STATUS")] Elasticsearch: $ES_STATUS"
echo "  [$(readiness_mark "$RAG_STATUS")] RAG index: $RAG_STATUS"
echo "  [$(readiness_mark "$TRIAGE_STATUS")] Triage baselines: $TRIAGE_STATUS"
echo "  [$(readiness_mark "$LLM_STATUS")] LLM: $LLM_STATUS"
echo "  [$(readiness_mark "$TOOLS_STATUS")] Linux/SIFT forensic tool pack: $TOOLS_STATUS"
if ! $WITH_TOOLS; then
    echo "      bash tools/fetch-linux-tools.sh"
fi
echo "  [OPTIONAL] Multi-machine SIFT / MCP client wiring:"
echo "      nexus sift setup"
echo "      nexus setup client"
echo "  [INFO] Remote SIFT executor: ./setup-linux.sh --with-tools --skip-es --skip-frontend"
echo "      nexus serve --http --host 0.0.0.0 --port 4508 --executor-only"
echo "  [INFO] nexus doctor exit code: $DOCTOR_RC (missing optional tools are reported, not hidden)"
echo ""
echo "==> Done. Start the server with:"
echo "      nexus serve                       # stdio mode"
echo "      nexus serve --http --port 4508    # HTTP mode + Examiner Portal"
