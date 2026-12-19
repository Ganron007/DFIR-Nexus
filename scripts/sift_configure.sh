#!/usr/bin/env bash
# Configure DFIR-Nexus on SIFT. Run ON the VM.
set -euo pipefail
ROOT="${HOME}/DFIR-Nexus"
cd "$ROOT"

echo "==> examiner + env"
export NEXUS_EXAMINER="${NEXUS_EXAMINER:-sansforensics}"
umask 077
python3 - <<'PY'
import os
import secrets
from pathlib import Path

path = Path(".env.sift")
values = {}
if path.exists():
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()

for key in (
    "NEXUS_AUDIT_SECRET",
    "NEXUS_PORTAL_PASSWORD",
    "NEXUS_APPROVE_PASSWORD",
    "NEXUS_BEARER_TOKEN",
):
    env_value = os.environ.get(key, "").strip()
    if env_value:
        values[key] = env_value
    elif not values.get(key):
        values[key] = secrets.token_urlsafe(24)

values["NEXUS_EXAMINER"] = os.environ.get("NEXUS_EXAMINER", "sansforensics").strip() or "sansforensics"
path.write_text("\n".join(f"{key}={value}" for key, value in values.items()) + "\n", encoding="utf-8")
PY
chmod 600 .env.sift
# shellcheck disable=SC1091
set -a && . .env.sift && set +a
echo "Generated missing secrets into .env.sift (chmod 600); values not printed."

echo "==> pip extras (http + detection + encrypt + triage — no rag/torch)"
.venv/bin/pip install -q -e ".[http,detection,encrypt,triage]"
echo PIP_OK

echo "==> examiner config + approval password"
.venv/bin/python - <<'PY'
import os
from pathlib import Path
import yaml
from nexus.auth import has_password, setup_password

examiner = os.environ.get("NEXUS_EXAMINER", "sansforensics")
cfg = Path.home() / ".nexus" / "config.yaml"
cfg.parent.mkdir(parents=True, exist_ok=True)
existing = {}
if cfg.exists():
    try:
        existing = yaml.safe_load(cfg.read_text()) or {}
    except Exception:
        existing = {}
existing["examiner"] = examiner
cfg.write_text(yaml.dump(existing, default_flow_style=False))
print("examiner", examiner)
if not has_password(examiner):
    pw = os.environ["NEXUS_APPROVE_PASSWORD"]
    print(setup_password(examiner, pw))
else:
    print("password already set")
PY

echo "==> nexus init (no triage download)"
.venv/bin/nexus init "SIFT-E2E" --examiner "$NEXUS_EXAMINER" --no-baselines --port 4508 || true

echo "==> restart serve"
pkill -f "nexus serve" || true
sleep 1
set -a && . .env.sift && set +a
nohup .venv/bin/nexus serve --http --host 0.0.0.0 --port 4508 \
  > "${HOME}/nexus-serve.log" 2>&1 </dev/null &
disown || true
sleep 4
ss -lntp | grep 4508 && echo SERVE_OK || echo SERVE_FAIL
tail -n 15 "${HOME}/nexus-serve.log" || true
echo CONFIGURE_DONE
