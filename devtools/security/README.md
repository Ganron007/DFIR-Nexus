# Python security-audit exceptions

`pip-audit` is strict: any unresolved advisory makes the command fail, including
Medium findings. The CI job passes only the IDs in `pip_audit_ignore.txt`; every
other advisory remains fatal.

## ChromaDB — embedded-only use; upstream has no fixed release

Advisories: `PYSEC-2026-311`, `PYSEC-2026-3814`, `PYSEC-2026-3815`,
`PYSEC-2026-3813` (CVE-2026-45829/45830/45831/45833).

Upstream proof: PyPI's latest ChromaDB is `1.5.9`; `pip-audit` reports no fixed
version. The advisories require ChromaDB's HTTP server endpoints and attacker
control of a model repository with `trust_remote_code=true`, or authenticated
cross-tenant server authorization. DFIR-Nexus uses only
`chromadb.PersistentClient(...)` in `src/nexus/tools/rag.py` and
`src/nexus/cli/init_cmd.py`; it does not start ChromaDB's HTTP server or expose
collection-creation/model-repository APIs. The affected server surface is not
present in this product.

## orjson — no safe upstream release; direct product use removed

Advisories: `PYSEC-2026-4404`, `PYSEC-2026-4405`, `PYSEC-2026-4403`,
`PYSEC-2026-4406` (CVE-2026-111186, CVE-2026-111189, CVE-2026-111182,
CVE-2026-120506).

Upstream proof: NVD/OSV record these as unfixed through `orjson 3.13.0`; PyPI's
latest is `3.13.0`. The direct `[triage]` dependency was removed after a
repo-wide search found no product import. Current ChromaDB, LangGraph SDK, and
LangSmith releases still require `orjson>=3.9/3.11`, so downgrading below the
affected ranges is impossible without abandoning those dependencies. The
product never calls `orjson` directly; residual exposure is limited to those
libraries' internal JSON handling. Re-audit on every dependency upgrade.

## setuptools — pycti metadata pin; affected build paths are absent

Advisories: `PYSEC-2026-3447` (CVE-2026-59890) and `GHSA-xmj3-9gf7-h52w`.

Upstream proof: fixed in setuptools `83.0.0` and `84.1.0` respectively, but the
latest supported `pycti 7.261215.0` still requires `setuptools~=82.0.0`; pip
rejects setuptools 84 as a dependency conflict. Searches of the installed pycti
package and DFIR-Nexus `src/`, `tests/`, and `devtools/` found no `pkg_resources`
or `setuptools` imports. DFIR-Nexus builds with Hatchling and never invokes the
affected setuptools `MANIFEST.in` sdist matching or legacy `Wheel.install_as_egg`
paths. Keep the compatible `82.0.x` line only while pycti requires it, and
re-audit when pycti relaxes the pin.

## OpenTelemetry API — Medium-only; OpenCTI pins the compatible line

Advisories: `CVE-2026-114603`, `CVE-2026-126360` (both Medium, CVSS 5.3).

Upstream proof: fixed in OpenTelemetry API `1.45.1`/`1.45.2`, but the latest
`pycti 7.261215.0` requires `opentelemetry-api~=1.35.0`. Upgrading the API alone
breaks the supported OpenCTI extra. These are Medium availability findings, not
High/Critical; keep the compatible `1.35.0` line and re-evaluate when pycti
publishes a release on a patched OpenTelemetry line.
