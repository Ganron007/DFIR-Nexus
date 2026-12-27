"""Phase 3A deployment-readiness contracts for source, wheel, and Compose users."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import sysconfig
import tomllib
import zipfile
from pathlib import Path

import yaml
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[1]


def _run(command: list[str], *, cwd: Path | None = None, input: str | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    purelib = sysconfig.get_paths()["purelib"]
    env["PYTHONPATH"] = os.pathsep.join(filter(None, (purelib, env.get("PYTHONPATH", ""))))
    return subprocess.run(command, cwd=cwd, input=input, capture_output=True, text=True, check=False, env=env)


def _minimal_source(tmp_path: Path) -> Path:
    source = tmp_path / "fresh-src"
    (source / "build_hooks").mkdir(parents=True)
    (source / "src" / "nexus").mkdir(parents=True)
    for name in ("pyproject.toml", "README.md", "LICENSE"):
        shutil.copy2(ROOT / name, source / name)
    shutil.copy2(ROOT / "build_hooks" / "conditional_spa.py", source / "build_hooks" / "conditional_spa.py")
    (source / "src" / "nexus" / "__init__.py").write_text('__version__ = "1.0.0"\n', encoding="utf-8")
    return source


def _venv_python(tmp_path: Path) -> Path:
    venv = tmp_path / "venv"
    made = _run([sys.executable, "-m", "venv", "--system-site-packages", str(venv)])
    assert made.returncode == 0, made.stdout + made.stderr
    return venv / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")


def test_fresh_clone_editable_install_and_conditional_spa_wheel(tmp_path: Path) -> None:
    """No frontend/dist: editable install succeeds; after a build, the wheel bundles it."""
    source = _minimal_source(tmp_path)
    assert not (source / "frontend" / "dist").exists()
    python = _venv_python(tmp_path)

    editable = _run([
        python, "-m", "pip", "install", "-e", str(source),
        "--no-deps", "--no-build-isolation", "--ignore-installed",
    ])
    assert editable.returncode == 0, editable.stdout + editable.stderr

    dist = source / "frontend" / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><title>Nexus</title>", encoding="utf-8")
    (dist / "assets" / "app.js").write_text("console.log('nexus')", encoding="utf-8")
    wheels = tmp_path / "wheels"
    built = _run([
        python, "-m", "pip", "wheel", str(source),
        "--no-deps", "--no-build-isolation", "--wheel-dir", str(wheels),
    ])
    assert built.returncode == 0, built.stdout + built.stderr
    [wheel] = list(wheels.glob("*.whl"))
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
    assert "nexus/dashboard/spa_dist/index.html" in names
    assert "nexus/dashboard/spa_dist/assets/app.js" in names


def test_pyproject_uses_conditional_spa_hook_not_static_force_include() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    wheel = project["tool"]["hatch"]["build"]["targets"]["wheel"]
    assert "force-include" not in wheel
    assert project["tool"]["hatch"]["build"]["hooks"]["custom"]["path"] == "build_hooks/conditional_spa.py"


def test_dockerfile_copies_build_hooks_before_editable_install() -> None:
    lines = (ROOT / "Dockerfile").read_text(encoding="utf-8").splitlines()
    copy_hooks = next(i for i, line in enumerate(lines) if line.strip() == "COPY build_hooks ./build_hooks")
    install = next(i for i, line in enumerate(lines) if line.strip() == 'RUN pip install --no-cache-dir -e ".[all]"')
    assert copy_hooks < install


def test_compose_has_health_gated_elasticsearch_and_nexus() -> None:
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    es = services["elasticsearch"]
    assert es["container_name"] == "${NEXUS_ES_CONTAINER_NAME:-nexus-es}"
    assert es["image"] == "docker.elastic.co/elasticsearch/elasticsearch:9.6.0"
    assert es["restart"] == "unless-stopped"
    assert "${NEXUS_ES_BIND:-127.0.0.1}:${NEXUS_ES_PORT:-9200}:9200" in es["ports"]
    assert "discovery.type=single-node" in es["environment"]
    assert "xpack.security.enabled=false" in es["environment"]
    assert any("nexus-es-data" in str(volume) for volume in es["volumes"])
    assert es["healthcheck"]["test"]
    nexus = services["dfir-nexus"]
    assert nexus["container_name"] == "${NEXUS_CONTAINER_NAME:-dfir-nexus}"
    assert nexus["env_file"] == [{"path": ".env", "required": False}]
    assert nexus["depends_on"]["elasticsearch"]["condition"] == "service_healthy"
    assert "NEXUS_ES_URL=http://elasticsearch:9200" in nexus["environment"]
    assert "${NEXUS_PORT:-4508}:4508" in nexus["ports"]
    joined = "\n".join(str(item) for item in nexus["environment"])
    for secret in ("NEXUS_AUDIT_SECRET", "NEXUS_PORTAL_PASSWORD", "NEXUS_BEARER_TOKEN"):
        assert f"{secret}=${{{secret}:?" in joined


def test_env_example_documents_core_sections_without_secrets() -> None:
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    for key in (
        "NEXUS_ES_URL", "NEXUS_ES_BIND", "NEXUS_ES_PORT", "NEXUS_TOOL_PATHS", "NEXUS_HAYABUSA_DIR",
        "NEXUS_AUDIT_SECRET", "NEXUS_PORTAL_PASSWORD", "NEXUS_BEARER_TOKEN",
        "NEXUS_LLM_MODEL", "NEXUS_LLM_BASE_URL", "NEXUS_LLM_API_KEY",
    ):
        assert key in text
    for section in ("Security / examiner identity", "Elasticsearch / N3 index", "LLM pipeline", "Optional live threat intelligence"):
        assert section in text
    for secret in ("NEXUS_AUDIT_SECRET", "NEXUS_PORTAL_PASSWORD", "NEXUS_BEARER_TOKEN", "NEXUS_LLM_API_KEY"):
        assert f"{secret}=\n" in text


def test_setup_scripts_parse_and_keep_compatible_flags(tmp_path: Path) -> None:
    for name in ("setup-linux.sh", "setup-macos.sh"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for flag in ("--no-venv", "--skip-init", "--skip-password", "--skip-frontend", "--skip-es", "--skip-data", "--non-interactive", "--with-tools"):
            assert flag in text
        bash = shutil.which("bash")
        if bash:
            parsed = subprocess.run(
                [bash, "-n"], input=text.replace("\r\n", "\n").encode("utf-8"),
                capture_output=True, check=False,
            )
            assert parsed.returncode == 0, parsed.stderr.decode("utf-8", errors="replace")

    windows = (ROOT / "setup-windows.ps1").read_text(encoding="utf-8")
    for flag in ("NoVenv", "SkipInit", "SkipPassword", "SkipFrontend", "SkipEs", "SkipData", "NonInteractive", "WithTools", "WithCollect"):
        assert flag in windows
    assert "[switch]$WithTools" in windows
    assert "[switch]$WithCollect" in windows
    pwsh = shutil.which("pwsh")
    if pwsh:
        parser = tmp_path / "parse-setup.ps1"
        parser.write_text(
            "param([string]$Path)\n"
            "$tokens=$null; $errors=$null\n"
            "[System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors) > $null\n"
            "if ($errors.Count) { $errors | Out-String | Write-Error; exit 1 }\n"
            "exit 0\n",
            encoding="utf-8",
        )
        parsed = _run([pwsh, "-NoProfile", "-File", str(parser), str(ROOT / "setup-windows.ps1")])
        assert parsed.returncode == 0, parsed.stdout + parsed.stderr


def test_setup_scripts_include_onboarding_steps_without_overwriting_env() -> None:
    for name in ("setup-linux.sh", "setup-macos.sh"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "if [ ! -f .env ]" in text
        assert "cp .env.example .env" in text
        assert "nexus-es" in text and "nexus-es-data" in text
        assert "data download-rag" in text and "data download-triage" in text
        assert "doctor --health-url skip" in text
        assert "Readiness summary" in text
    windows = (ROOT / "setup-windows.ps1").read_text(encoding="utf-8")
    assert "if (-not (Test-Path .env))" in windows
    assert "Copy-Item .env.example .env" in windows
    assert "nexus-es" in windows and "nexus-es-data" in windows
    assert "data download-rag" in windows and "data download-triage" in windows
    assert "doctor --health-url skip" in windows
    assert "Readiness summary" in windows


def test_setup_scripts_expose_modular_tool_commands() -> None:
    windows = (ROOT / "setup-windows.ps1").read_text(encoding="utf-8")
    for command in (
        "pwsh -File devtools/runbook/zimmerman_net10.ps1 -Install",
        "pwsh -File tools/fetch-windows-tools.ps1",
        "pwsh -File tools/fetch-ir-collect.ps1",
        "nexus sift setup",
        "nexus setup client",
        "tools/windows/kape/",
    ):
        assert command in windows
    assert "dotnet --list-runtimes" in windows
    assert "Microsoft.NETCore.App 10." in windows

    for name in ("setup-linux.sh", "setup-macos.sh"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for command in (
            "bash tools/fetch-linux-tools.sh",
            "nexus sift setup",
            "nexus setup client",
            "nexus serve --http --host 0.0.0.0 --port 4508 --executor-only",
        ):
            assert command in text


def test_sift_configure_uses_valid_extras_and_random_secrets() -> None:
    text = (ROOT / "scripts/sift_configure.sh").read_text(encoding="utf-8")
    assert ".[http,detection,encrypt,triage]" in text
    assert ".[http,dfir,detection,encrypt]" not in text
    assert "lab-sift-portal" not in text
    assert "LabSift!Approve9" not in text
    assert "secrets.token_urlsafe(24)" in text
    assert "NEXUS_BEARER_TOKEN" in text
    assert "chmod 600 .env.sift" in text
    bash = shutil.which("bash")
    if bash:
        parsed = subprocess.run(
            [bash, "-n"], input=text.replace("\r\n", "\n").encode("utf-8"),
            capture_output=True, check=False,
        )
        assert parsed.returncode == 0, parsed.stderr.decode("utf-8", errors="replace")


def test_deploy_sift_is_parameterized_and_copies_build_hooks() -> None:
    text = (ROOT / "scripts/deploy_sift.py").read_text(encoding="utf-8")
    compile(text, str(ROOT / "scripts/deploy_sift.py"), "exec")
    assert "192.168.77.135" not in text
    assert "cadre-sift-key" not in text
    for name in ("NEXUS_SIFT_SSH_HOST", "NEXUS_SIFT_SSH_USER", "NEXUS_SIFT_SSH_KEY"):
        assert name in text
    assert 'ROOT / "build_hooks"' in text
    assert "argparse" in text


def test_public_docs_include_four_layer_setup_map() -> None:
    import re

    for name in ("README.md", "Docs/SETUP.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "4-Layer Setup Map" in text
        for i in range(4):
            assert re.search(rf"\*\*(?:Layer {i}|L{i})\b", text), f"Missing Layer {i}/L{i} in {name}"
        assert "nexus sift setup" in text
        assert "nexus setup client" in text


def test_dockerignore_excludes_local_secrets_and_client_configs() -> None:
    text = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    for entry in (".env", ".mcp.json", "claude_desktop_config.json", "nexus-config.json"):
        assert entry in text
    assert "!.env.example" in text


def test_security_pins_and_ci_scans_are_present() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    dependencies = project["project"]["dependencies"]
    assert "mcp>=1.30.0,<2" in dependencies
    assert "certifi>=2026.10.19" in dependencies
    assert "urllib3>=2.8.0" in dependencies
    extras = project["project"]["optional-dependencies"]
    assert "starlette>=1.3.1" in extras["http"]
    assert "orjson>=3.0" not in extras["triage"]
    assert "filelock>=4.3.0" in extras["rag"]
    assert "aiohttp>=3.14.4" in extras["rag"]
    assert "multidict>=6.9.1,<7" in extras["rag"]
    assert "pycti>=7.261215.0" in extras["opencti"]
    assert "oauthlib>=4.0.1" in extras["opencti"]
    assert "pyjwt[crypto]>=2.15.1,<3" in extras["opencti"]
    assert "langgraph>=1.2.14,<2" in extras["pipeline"]
    assert "langgraph-sdk>=0.4.6,<0.5" in extras["pipeline"]
    assert "msgpack>=1.2.3" in extras["pipeline"]

    frontend = json.loads((ROOT / "frontend" / "package.json").read_text(encoding="utf-8"))
    dev = frontend["devDependencies"]
    assert Version(dev["vite"].lstrip("^")) >= Version("6.4.6")
    assert Version(dev["vitest"].lstrip("^")) >= Version("4.1.12")
    assert Version(frontend["dependencies"]["react-router-dom"].lstrip("^")) >= Version("7.18.8")
    assert Version(frontend["overrides"]["undici"].lstrip("^")) >= Version("7.30.5")

    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    jobs = workflow["jobs"]
    assert "security" in jobs
    python_steps = "\n".join(str(step.get("run", "")) for step in jobs["test"]["steps"])
    frontend_steps = "\n".join(str(step.get("run", "")) for step in jobs["frontend"]["steps"])
    security_steps = "\n".join(str(step.get("run", "")) for step in jobs["security"]["steps"])
    assert "pip_audit_check.py" in python_steps
    assert "pip_audit_check.py" in security_steps
    assert "npm audit --omit=dev --audit-level=high" in frontend_steps
    assert "npm audit --audit-level=high" in frontend_steps


def test_python_audit_exceptions_are_explicit_and_documented() -> None:
    ids = {
        line.strip() for line in (ROOT / "devtools/security/pip_audit_ignore.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    assert {
        "PYSEC-2026-311", "PYSEC-2026-3814", "PYSEC-2026-3815", "PYSEC-2026-3813",
        "PYSEC-2026-4405", "PYSEC-2026-4403", "PYSEC-2026-4406", "PYSEC-2026-4404",
        "CVE-2026-114603", "CVE-2026-126360",
        "PYSEC-2026-3447", "GHSA-xmj3-9gf7-h52w",
    } == ids
    documentation = (ROOT / "devtools/security/README.md").read_text(encoding="utf-8")
    assert "upstream has no fixed release" in documentation
    assert "PersistentClient" in documentation
    assert "pycti metadata pin" in documentation
    assert "Medium" in documentation


def test_wheel_install_uses_cwd_env_file(tmp_path: Path, monkeypatch) -> None:
    from nexus import envfile

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    fake_site = tmp_path / "site-packages"
    monkeypatch.setattr(envfile, "__file__", str(fake_site / "nexus" / "envfile.py"))
    monkeypatch.chdir(workspace)
    assert envfile.env_file_path() == workspace / ".env"


def test_setup_scripts_harden_es_bind_restart_and_status_marks() -> None:
    windows = (ROOT / "setup-windows.ps1").read_text(encoding="utf-8")
    assert '--restart unless-stopped -p "127.0.0.1:${esPort}:9200"' in windows
    assert '$toolsStatus = "ready"' in windows
    assert '$collectStatus = "ready"' in windows
    assert '$toolsStatus = "requested"' not in windows
    assert '$collectStatus = "requested"' not in windows

    linux = (ROOT / "setup-linux.sh").read_text(encoding="utf-8")
    assert '--restart unless-stopped -p "127.0.0.1:${ES_PORT}:9200"' in linux
    assert "/proc/sys/vm/max_map_count" in linux
    assert "sudo sysctl -w vm.max_map_count=262144" in linux

    macos = (ROOT / "setup-macos.sh").read_text(encoding="utf-8")
    assert '--restart unless-stopped -p "127.0.0.1:${ES_PORT}:9200"' in macos


def test_repo_tools_dirs_handles_lowercase_and_capital_tools(tmp_path: Path) -> None:
    from nexus.collect.paths import dir_identity, repo_tools_dirs

    lower = tmp_path / "tools" / "linux"
    lower.mkdir(parents=True)
    found = repo_tools_dirs("linux", tmp_path)
    assert found == [lower]

    win_cap = tmp_path / "Tools" / "windows"
    win_cap.mkdir(parents=True)
    found_win = repo_tools_dirs("windows", tmp_path)
    assert len(found_win) == 1 and os.path.samefile(found_win[0], win_cap)

    # When both names refer to the same directory (case-insensitive FS) they deduplicate.
    lower_win = tmp_path / "tools" / "windows"
    lower_win.mkdir(parents=True, exist_ok=True)
    deduped = repo_tools_dirs("windows", tmp_path)
    assert len({dir_identity(p) for p in deduped}) == len(deduped)
    assert os.path.samefile(deduped[0], lower_win)


def test_data_build_rag_delta_cli_no_embed(tmp_path: Path, monkeypatch) -> None:
    from typer.testing import CliRunner

    from nexus.cli.data_cmd import app as data_app
    from nexus.config import settings

    monkeypatch.setattr(settings, "data_root", tmp_path / "data")
    runner = CliRunner()
    result = runner.invoke(data_app, ["build-rag-delta", "--only", "mbc_capa", "--no-embed"])
    assert result.exit_code == 0, result.output
    manifest = tmp_path / "data" / "rag" / "sources" / "local" / "_manifest.json"
    assert manifest.is_file()
    data = json.loads(manifest.read_text(encoding="utf-8"))
    assert data["sources"]["mbc_capa"]["count"] > 0


def test_no_stale_pypi_install_hints_in_runtime_code() -> None:
    hits = []
    for path in (ROOT / "src" / "nexus").rglob("*.py"):
        text = path.read_text(encoding="utf-8", errors="replace")
        if "pip install dfir-nexus" in text:
            hits.append(str(path.relative_to(ROOT)))
    assert hits == [], f"Stale PyPI install hints remain: {hits}"


def test_no_hardcoded_lab_sift_defaults() -> None:
    for rel in ("src/nexus/case/sift_sync.py", "src/nexus/cli/sift_cmd.py"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "192.168.77.135" not in text, f"Hardcoded lab IP in {rel}"
        assert "cadre-sift-key" not in text, f"Hardcoded lab key in {rel}"


def test_doctor_treats_unconfigured_sift_ssh_as_optional(monkeypatch) -> None:
    from nexus.cli import doctor_cmd

    monkeypatch.delenv("NEXUS_SIFT_SSH_HOST", raising=False)
    rows = doctor_cmd._environment_checks()
    sift_rows = [r for r in rows if r[0] == "sift ssh"]
    assert sift_rows == [("sift ssh", True, "not configured (optional)")]


def test_doctor_memprocfs_pin_requires_binary(tmp_path: Path) -> None:
    from nexus.cli import doctor_cmd

    extra_root = tmp_path / "tools" / "windows" / "extra"
    wrapper_dir = extra_root / "memprocfs"
    wrapper_dir.mkdir(parents=True)
    (wrapper_dir / "run-memprocfs.py").write_text("# wrapper only\n", encoding="utf-8")

    assert doctor_cmd._pin_binary_hit([extra_root], "memprocfs") is None

    (wrapper_dir / "vmm.dll").write_bytes(b"stub")
    hit = doctor_cmd._pin_binary_hit([extra_root], "memprocfs")
    assert hit is not None and hit.name == "vmm.dll"


def test_conditional_spa_hook_wheel_only(tmp_path: Path) -> None:
    import importlib.util

    hook_path = ROOT / "build_hooks" / "conditional_spa.py"
    spec = importlib.util.spec_from_file_location("conditional_spa", hook_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    dist = tmp_path / "frontend" / "dist"
    dist.mkdir(parents=True)
    (dist / "index.html").write_text("<html></html>", encoding="utf-8")

    sdist_hook = mod.ConditionalSpaHook(str(tmp_path), {}, None, None, str(tmp_path), "sdist")
    sdist_data: dict = {}
    sdist_hook.initialize("standard", sdist_data)
    assert "force_include" not in sdist_data

    wheel_hook = mod.ConditionalSpaHook(str(tmp_path), {}, None, None, str(tmp_path), "wheel")
    wheel_data: dict = {}
    wheel_hook.initialize("standard", wheel_data)
    assert wheel_data["force_include"]["frontend/dist"] == "nexus/dashboard/spa_dist"
