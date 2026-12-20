"""RAG knowledge search — real ChromaDB semantic search over IR knowledge base.

Downloads a pre-built index (~22K records, ~50MB) from GitHub releases, or
builds locally. Searches cover the bundle's Sigma rules, MITRE ATT&CK, Atomic
Red Team, Splunk, KAPE, Velociraptor, LOLBAS and GTFOBins **plus** the local
registry delta (Insider Threat Matrix, ATT&CK detection strategies, ATLAS,
MBC capa mappings) built by ``nexus data build-rag-delta`` (or
``scripts/build_rag_sources.py``).
"""

import contextlib
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from nexus.audit import AuditWriter
from nexus.config import settings

logger = logging.getLogger(__name__)

try:
    import chromadb
    from sentence_transformers import SentenceTransformer
    _HAS_RAG = True
except ImportError:
    _HAS_RAG = False

MAX_TEXT_LENGTH = 1500
MAX_TOP_K = 50
MAX_RETRIEVE = 500
# Default embedding model used by the prebuilt index. Every operator uses
# this HuggingFace id; SentenceTransformer resolves it from the local hub
# cache when present (no network). Override with NEXUS_RAG_MODEL (or the
# alias NEXUS_RAG_EMBED_MODEL) to a HuggingFace id or a snapshot directory.
# The model MUST match the embeddings stored in the index.
DEFAULT_MODEL_NAME = "BAAI/bge-base-en-v1.5"

MITRE_ID_PATTERN = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)

# Prebuilt index release assets are currently fetched from this upstream
# GitHub repository. Operators can host their own release and point here
# instead via NEXUS_RAG_RELEASE_REPO ("owner/repo").
_DEFAULT_RELEASE_REPO = "AppliedIR/sift-mcp"
CHUNK_SIZE = 1024 * 1024
_ASSETS = ("rag-index.tar.zst", "rag-checksums.sha256")


def _release_repo() -> str:
    """GitHub repo (owner/name) hosting the RAG index release assets."""
    return os.environ.get("NEXUS_RAG_RELEASE_REPO") or _DEFAULT_RELEASE_REPO


def _rag_model_name() -> str:
    """Configured embedding model id or explicit local directory."""
    return (
        os.environ.get("NEXUS_RAG_MODEL")
        or os.environ.get("NEXUS_RAG_EMBED_MODEL")
        or DEFAULT_MODEL_NAME
    ).strip()


def _hf_home() -> Path:
    raw = os.environ.get("HF_HOME") or os.environ.get("HUGGINGFACE_HUB_CACHE")
    if raw:
        p = Path(raw)
        # HUGGINGFACE_HUB_CACHE may already be .../hub
        return p if p.name == "hub" else p
    return Path.home() / ".cache" / "huggingface"


def resolve_hf_snapshot(model_id: str) -> Path | None:
    """Return the local HuggingFace hub snapshot dir for ``org/name``, if cached."""
    if not model_id or model_id.startswith(".") or Path(model_id).is_absolute():
        return None
    if "/" not in model_id and not model_id.startswith("models--"):
        return None
    hf = _hf_home()
    hub = hf / "hub" if hf.name != "hub" else hf
    repo = "models--" + model_id.replace("/", "--")
    base = hub / repo
    if not base.is_dir():
        return None
    revision = (os.environ.get("NEXUS_RAG_MODEL_REVISION") or "main").strip()
    ref_file = base / "refs" / revision
    snap_id = ""
    if ref_file.is_file():
        snap_id = ref_file.read_text(encoding="utf-8").strip()
    snap_root = base / "snapshots"
    if snap_id:
        candidate = snap_root / snap_id
        if candidate.is_dir():
            return candidate
    if snap_root.is_dir():
        dirs = sorted(p for p in snap_root.iterdir() if p.is_dir())
        if len(dirs) == 1:
            return dirs[0]
    return None


def resolve_embedding_source() -> dict[str, Any]:
    """Resolve how SentenceTransformer should load the RAG embedder.

    Preference:
      1. NEXUS_RAG_MODEL / NEXUS_RAG_EMBED_MODEL pointing at an existing dir
      2. HuggingFace id with a local hub snapshot (offline)
      3. HuggingFace id (may download on first use)
    """
    configured = _rag_model_name() or DEFAULT_MODEL_NAME
    as_path = Path(configured)
    if as_path.is_dir():
        return {
            "model_id": DEFAULT_MODEL_NAME if configured == str(as_path) else configured,
            "load_path": str(as_path.resolve()),
            "local_files_only": True,
            "source": "explicit_dir",
        }
    snap = resolve_hf_snapshot(configured)
    if snap is not None:
        return {
            "model_id": configured,
            "load_path": str(snap.resolve()),
            "local_files_only": True,
            "source": "hf_hub_cache",
        }
    return {
        "model_id": configured,
        "load_path": configured,
        "local_files_only": False,
        "source": "huggingface_id",
    }


def _get_index_dir() -> Path:
    return settings.data_root / "rag"


def _rag_bundle_metadata(idx_dir: Path) -> dict[str, Any]:
    """Bundle provenance + local source files (for a future local rebuild)."""
    out: dict[str, Any] = {}
    try:
        meta = json.loads((Path(idx_dir) / "metadata.json").read_text(encoding="utf-8"))
        if isinstance(meta, dict):
            for key in (
                "bundle_tag", "created", "install_method", "model",
                "record_count", "source_count",
            ):
                value = meta.get(key)
                if value not in (None, "", [], {}):
                    out[key] = value
    except (OSError, ValueError):
        pass
    sources_dir = Path(idx_dir) / "sources"
    if sources_dir.is_dir():
        out["local_source_files"] = sorted(
            p.relative_to(sources_dir).with_suffix("").as_posix()
            for p in sources_dir.glob("**/*.jsonl")
        )
    return out


DELTA_COLLECTION = "ir_knowledge_extra"
LOCAL_SOURCES_SUBDIR = Path("sources") / "local"
RAG_BUILD_TAG = "nexus_rag_build"
_REBUILD_BATCH = 256
# One rebuild at a time on the server path: concurrent builds could interleave
# collection delete/create/upsert (script use stays lock-free).
_REBUILD_LOCK = threading.Lock()


def _local_sources_dir(index_dir: Path) -> Path:
    return Path(index_dir) / LOCAL_SOURCES_SUBDIR


def _collection_space(collection: Any) -> str:
    """Distance space a Chroma collection was created with (default l2)."""
    try:
        return str((collection.metadata or {}).get("hnsw:space") or "l2").lower()
    except Exception:  # noqa: BLE001 — be permissive about client types
        return "l2"


def _open_delta_collection(client: Any, vendor: Any) -> Any | None:
    """Open the delta only when its scoring space matches the vendor index.

    Mixing ``cosine`` (the bundle) and ``l2`` (Chroma's default) makes
    ``score = 1 - distance`` mean different things per collection and biases
    every merged ranking — a mismatched delta is ignored until rebuilt.
    """
    try:
        col = client.get_collection(DELTA_COLLECTION)
    except Exception:  # noqa: BLE001 — delta is optional
        return None
    wanted, got = _collection_space(vendor), _collection_space(col)
    if got != wanted:
        logger.warning(
            "Delta collection %s uses %s space but the vendor index uses %s; "
            "run forensic_rag_rebuild() to rebuild it",
            DELTA_COLLECTION, got, wanted,
        )
        return None
    return col


def _load_embedder() -> tuple[Any, str]:
    """Load the RAG embedder without requiring an existing vendor collection."""
    from sentence_transformers import SentenceTransformer

    source = resolve_embedding_source()
    st_kwargs: dict[str, Any] = {}
    if source["local_files_only"]:
        st_kwargs["local_files_only"] = True
    device = (os.environ.get("NEXUS_RAG_DEVICE") or "").strip().lower()
    if device and device != "auto":
        st_kwargs["device"] = device
    model = SentenceTransformer(source["load_path"], **st_kwargs)
    return model, str(source["model_id"])


def rebuild_local_index(
    index_dir: Path | str,
    data_dir: Path | str | None = None,
    collection: str = DELTA_COLLECTION,
    prune: bool = True,
    encode: Any = None,
    allow_model_mismatch: bool = False,
) -> dict[str, Any]:
    """Build/refresh a LOCAL delta collection from JSONL sources.

    ``data_dir`` defaults to ``<index>/sources/local`` (our generated docs) and
    may be a folder or a single ``.jsonl`` file. Vendor docs live in
    ``ir_knowledge`` and are never touched here; the delta collection is
    queried *alongside* the vendor one, so the downloaded bundle stays
    pristine and re-downloadable.

    Safety guards:
    - the delta is created with the **same distance space as the vendor
      index** (the bundle uses ``cosine``; a legacy ``l2`` delta is deleted
      and rebuilt) so merged scores stay comparable;
    - a build is refused when the index records a different embedding model
      than the resolved one (``allow_model_mismatch=True`` bypasses).

    ``encode`` is an injectable callable ``(texts) -> list[list[float]]`` used
    by tests; production loads the same model the query path uses (vectors and
    queries must share the embedding space).
    """
    import time as _time
    from datetime import UTC, datetime

    import chromadb

    index_dir = Path(index_dir)
    src_path = Path(data_dir) if data_dir else _local_sources_dir(index_dir)
    if not src_path.exists():
        return {
            "status": "empty",
            "error": f"no local sources at {src_path}",
            "hint": "run 'nexus data build-rag-delta' to generate and embed local sources",
        }
    from nexus.rag.sources import load_directory, load_jsonl

    docs = list(load_jsonl(src_path)) if src_path.is_file() else load_directory(src_path)
    if not docs:
        return {"status": "empty", "error": f"no documents in {src_path}"}

    # Guard: a bundle recorded with a different model means the vectors would
    # be silently incomparable - refuse unless the operator deliberately
    # rebuilds the whole index.
    index_model = ""
    try:
        meta = json.loads((index_dir / "metadata.json").read_text(encoding="utf-8"))
        index_model = str(meta.get("model") or "")
    except (OSError, ValueError):
        pass
    configured_model = str(resolve_embedding_source()["model_id"])
    if (
        index_model
        and configured_model
        and index_model != configured_model
        and not allow_model_mismatch
    ):
        return {
            "status": "model_mismatch",
            "error": (
                f"index records model {index_model!r} but the resolved embedder is "
                f"{configured_model!r}; mixing embedding spaces would corrupt retrieval"
            ),
            "hint": "pass allow_model_mismatch=True only when rebuilding the whole index",
        }

    t0 = _time.monotonic()
    model_id = ""
    if encode is None:
        model, model_id = _load_embedder()
        encode = lambda texts: model.encode(texts, batch_size=64).tolist()  # noqa: E731

    chroma_path = index_dir / "chroma"
    chroma_path.mkdir(parents=True, exist_ok=True)
    client = chromadb.PersistentClient(path=str(chroma_path))

    # Mirror the vendor's distance space so `score = 1 - distance` means the
    # same thing in both collections (the bundle uses cosine; Chroma's own
    # default is l2 - mixing them biases every merged ranking).
    vendor_space = ""
    with contextlib.suppress(Exception):  # vendor index may not exist yet
        vendor_space = _collection_space(client.get_collection("ir_knowledge"))
    target_space = vendor_space or "cosine"

    recreated = False
    col = None
    try:
        col = client.get_collection(collection)
    except Exception:  # noqa: BLE001 — not created yet
        col = None
    if col is not None and _collection_space(col) != target_space:
        client.delete_collection(collection)
        col = None
        recreated = True
    if col is None:
        col = client.create_collection(collection, metadata={"hnsw:space": target_space})

    now = datetime.now(UTC).isoformat()
    sources: dict[str, int] = {}
    upserted = 0
    for start in range(0, len(docs), _REBUILD_BATCH):
        batch = docs[start:start + _REBUILD_BATCH]
        vectors = encode([d.text for d in batch])
        ids, texts, metas = [], [], []
        for doc, _vector in zip(batch, vectors, strict=True):
            sources[doc.source] = sources.get(doc.source, 0) + 1
            ids.append(doc.id)
            texts.append(doc.text)
            meta = {
                "source": doc.source,
                "title": doc.title,
                "technique_id": doc.technique_id,
                "platform": doc.platform,
                "built_by": RAG_BUILD_TAG,
                "built_at": now,
            }
            for key, value in (doc.metadata or {}).items():
                if value in (None, "", [], {}):
                    continue
                meta[str(key)] = value if isinstance(value, (int, float, bool)) else str(value)[:400]
            metas.append(meta)
        col.upsert(ids=ids, documents=texts, embeddings=vectors, metadatas=metas)
        upserted += len(batch)

    pruned = 0
    if prune:
        keep = {doc.id for doc in docs}
        existing = col.get(include=[]).get("ids") or []
        stale = [i for i in existing if i not in keep]
        for start in range(0, len(stale), _REBUILD_BATCH):
            col.delete(ids=stale[start:start + _REBUILD_BATCH])
        pruned = len(stale)

    return {
        "status": "ok",
        "collection": collection,
        "space": target_space,
        "recreated": recreated,
        "documents": len(docs),
        "upserted": upserted,
        "pruned": pruned,
        "sources": dict(sorted(sources.items())),
        "model": model_id or "(injected)",
        "elapsed_ms": int((_time.monotonic() - t0) * 1000),
    }


def delta_stats(index_dir: Path | str, collection: str = DELTA_COLLECTION) -> dict[str, Any]:
    """Record/source counts for the local delta collection (0 when absent)."""
    chroma_path = Path(index_dir) / "chroma"
    if not chroma_path.exists():
        return {"count": 0, "sources": {}}
    import chromadb
    try:
        client = chromadb.PersistentClient(path=str(chroma_path))
        col = client.get_collection(collection)
    except Exception:  # noqa: BLE001 — delta is optional
        return {"count": 0, "sources": {}}
    metas = col.get(include=["metadatas"]).get("metadatas") or []
    sources: dict[str, int] = {}
    for meta in metas:
        name = str((meta or {}).get("source") or "?")
        sources[name] = sources.get(name, 0) + 1
    return {"count": col.count(), "sources": dict(sorted(sources.items()))}


def merge_search_rows(
    rows: list[dict[str, Any]],
    top_k: int,
) -> list[dict[str, Any]]:
    """Dedupe by id and rank by score across vendor + delta collections."""
    best: dict[str, dict[str, Any]] = {}
    for row in rows:
        key = str(row.get("id") or f"{row.get('source')}:{row.get('title')}")
        current = best.get(key)
        if current is None or row.get("score", 0) > current.get("score", 0):
            best[key] = row
    ranked = sorted(best.values(), key=lambda r: r.get("score", 0), reverse=True)[:top_k]
    for i, row in enumerate(ranked):
        row["rank"] = i + 1
    return ranked


def _check_rag_available() -> tuple[bool, str]:
    if not _HAS_RAG:
        return False, 'RAG dependencies not installed. Install the [rag] extra: pip install -e ".[rag]" or "<wheel>[rag]"'
    return True, ""


def _github_headers() -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        try:
            result = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                token = result.stdout.strip()
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _fetch_latest_release() -> dict:
    headers = _github_headers()
    url = f"https://api.github.com/repos/{_release_repo()}/releases?per_page=100"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        releases = json.loads(resp.read())
        matching = [
            r for r in releases
            if r["tag_name"].startswith("rag-index-")
            and any(a["name"] == "rag-index.tar.zst" for a in r.get("assets", []))
        ]
        if matching:
            return matching[0]
        raise ValueError("No RAG index releases found")


def _download_asset(url: str, dest: Path) -> None:
    headers = _github_headers()
    headers["Accept"] = "application/octet-stream"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=300) as resp:
        total = int(resp.headers.get("Content-Length", 0))
        downloaded = 0
        with open(dest, "wb") as f:
            while True:
                chunk = resp.read(CHUNK_SIZE)
                if not chunk:
                    break
                f.write(chunk)
                downloaded += len(chunk)
                if total > 0:
                    pct = downloaded * 100 // total
                    mb = downloaded / (1024 * 1024)
                    print(f"\r  {dest.name}: {mb:.1f} MB ({pct}%)", end="", flush=True)
        print()


def _verify_checksums(
    temp_dir: Path,
    required_files: tuple[str, ...] = ("rag-index.tar.zst",),
) -> bool:
    """Fail-closed SHA-256 verification of downloaded RAG assets."""
    checksum_file = temp_dir / "rag-checksums.sha256"
    if not checksum_file.is_file():
        print("  FAILED: rag-checksums.sha256 missing")
        return False
    root = temp_dir.resolve()
    verified: set[str] = set()
    ok = True
    for line in checksum_file.read_text(encoding="utf-8", errors="replace").strip().splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        expected = parts[0].strip().lower()
        fname = parts[1].strip().lstrip("*")
        if not fname or Path(fname).name != fname or ".." in fname:
            print(f"  FAILED: invalid checksum filename {fname!r}")
            return False
        fpath = (root / fname).resolve()
        if fpath.parent != root or not fpath.is_file():
            print(f"  FAILED: missing target {fname}")
            ok = False
            continue
        actual = hashlib.sha256(fpath.read_bytes()).hexdigest()
        if actual == expected:
            print(f"  OK: {fname}")
            verified.add(fname)
        else:
            print(f"  FAILED: {fname}")
            ok = False
    if not verified:
        print("  FAILED: checksum manifest contained no verified entries")
        return False
    for req in required_files:
        if req not in verified:
            print(f"  FAILED: required asset {req} missing checksum entry")
            return False
    return ok


def _extract_bundle(src: Path, dest: Path) -> None:
    import zstandard as zstd
    dctx = zstd.ZstdDecompressor()
    with open(src, "rb") as compressed, dctx.stream_reader(compressed) as reader, \
            tarfile.open(fileobj=reader, mode="r|") as tar:
        if hasattr(tarfile, "data_filter"):
            tar.extractall(path=dest, filter="data")
        else:
            tar.extractall(path=dest)


def _verify_index(data_dir: Path) -> bool:
    chroma_path = data_dir / "chroma"
    if not chroma_path.exists():
        print("  ChromaDB directory not found")
        return False
    try:
        client = chromadb.PersistentClient(path=str(chroma_path))
        collection = client.get_collection("ir_knowledge")
        count = collection.count()
        if count < 20000:
            print(f"  Only {count:,} records (expected 20,000+)")
            return False
        print(f"  Collection: {count:,} records")
        return True
    except Exception as e:
        print(f"  ChromaDB load failed: {e}")
        return False


class RAGIndex:
    def __init__(self, index_dir: Path | None = None):
        self.index_dir = index_dir or _get_index_dir()
        self.model: SentenceTransformer | None = None
        self.collection: Any = None
        self.delta_collection: Any = None
        self.available_sources: list[str] = []
        self._mitre_lookup: dict[str, str] = {}
        self._loaded = False
        self._embed_source: dict[str, Any] | None = None

    @property
    def is_loaded(self) -> bool:
        return self._loaded

    def load(self) -> None:
        if self._loaded:
            return
        logger.info("Loading RAG index...")
        chroma_path = self.index_dir / "chroma"
        if not chroma_path.exists():
            raise FileNotFoundError(
                "RAG index not found. Run forensic_rag_rebuild() or "
                "forensic_rag_download() to install."
            )
        source = resolve_embedding_source()
        self._embed_source = source
        logger.info(
            "RAG embedder: id=%s path=%s source=%s local_only=%s",
            source["model_id"],
            source["load_path"],
            source["source"],
            source["local_files_only"],
        )
        st_kwargs: dict[str, Any] = {}
        if source["local_files_only"]:
            st_kwargs["local_files_only"] = True
        # Device override: NEXUS_RAG_DEVICE=cpu|cuda|cuda:0|mps (default: auto —
        # SentenceTransformer picks CUDA when the installed torch has CUDA).
        device = (os.environ.get("NEXUS_RAG_DEVICE") or "").strip().lower()
        if device and device != "auto":
            st_kwargs["device"] = device
        self.model = SentenceTransformer(source["load_path"], **st_kwargs)
        client = chromadb.PersistentClient(path=str(chroma_path))
        self.collection = client.get_collection("ir_knowledge")
        self.delta_collection = _open_delta_collection(client, self.collection)
        self._load_available_sources()
        self._load_mitre_lookup()
        count = self.collection.count()
        logger.info(
            f"Ready: {count} records from {len(self.available_sources)} sources "
            f"(device={self.model.device})"
        )
        self._loaded = True

    def refresh_delta(self) -> bool:
        """Re-open the delta collection after an in-process rebuild.

        Returns True when a space-compatible delta is visible; False when it
        is absent or was built with a different distance space than the
        vendor index (``_open_delta_collection`` refuses the mismatch).
        """
        import chromadb

        chroma_path = self.index_dir / "chroma"
        if not chroma_path.exists():
            self.delta_collection = None
            return False
        client = chromadb.PersistentClient(path=str(chroma_path))
        self.delta_collection = _open_delta_collection(client, self.collection)
        self._load_available_sources()
        return self.delta_collection is not None

    def _load_available_sources(self) -> None:
        sources: set[str] = set()
        metadata_file = self.index_dir / "metadata.json"
        if metadata_file.exists():
            try:
                with open(metadata_file, encoding="utf-8") as f:
                    meta = json.load(f)
                sources.update(str(s) for s in (meta.get("sources") or []))
            except (OSError, json.JSONDecodeError):
                pass
        if not sources and self.collection is not None:
            for m in self.collection.get(include=["metadatas"])["metadatas"]:
                if m and m.get("source"):
                    sources.add(str(m["source"]))
        if self.delta_collection is not None:
            try:
                for m in self.delta_collection.get(include=["metadatas"])["metadatas"]:
                    if m and m.get("source"):
                        sources.add(str(m["source"]))
            except Exception:  # noqa: BLE001 — delta is optional
                pass
        self.available_sources = sorted(sources)

    def _load_mitre_lookup(self) -> None:
        sources_dir = self.index_dir / "sources"
        mitre_jsonl = sources_dir / "mitre_attack.jsonl"
        if not mitre_jsonl.exists():
            return
        lookup: dict[str, str] = {}
        try:
            with open(mitre_jsonl, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                        meta = record.get("metadata", {})
                        title = meta.get("title", "")
                        tid = meta.get("mitre_techniques", "")
                        if tid and title and re.match(r"^T\d{4}(\.\d{3})?$", tid.strip().upper()) \
                                and not title.endswith(" Mitigation"):
                            lookup[tid.strip().upper()] = title
                    except json.JSONDecodeError:
                        continue
        except OSError:
            pass
        self._mitre_lookup = lookup

    def _augment_query(self, query: str) -> str:
        if not self._mitre_lookup:
            return query
        def replace_id(m: re.Match) -> str:
            tid = m.group(1).upper()
            if tid in self._mitre_lookup:
                return f"{tid} {self._mitre_lookup[tid]}"
            return m.group(0)
        return MITRE_ID_PATTERN.sub(replace_id, query)

    def _get_matching_sources(self, source_filter: str | None) -> list[str]:
        if not source_filter:
            return self.available_sources
        sf = source_filter.lower()
        return [s for s in self.available_sources if sf in s.lower() or s.lower() in sf]

    def search(
        self,
        query: str,
        top_k: int = 5,
        source: str | None = None,
        source_ids: list[str] | None = None,
        technique: str | None = None,
        platform: str | None = None,
    ) -> dict[str, Any]:
        if not self._loaded:
            self.load()
        if not isinstance(top_k, int) or top_k < 1:
            top_k = 5
        elif top_k > MAX_TOP_K:
            top_k = MAX_TOP_K

        augmented = self._augment_query(query)
        retrieve_k = top_k
        if source or source_ids or technique or platform:
            retrieve_k = min(MAX_RETRIEVE, top_k * 50)

        source_ids_set: set[str] | None = None
        if source_ids:
            extracted: set[str] = set()
            for s in source_ids:
                if isinstance(s, str):
                    extracted.add(s)
                elif isinstance(s, dict):
                    val = s.get("id") or s.get("source") or s.get("source_id") or s.get("name")
                    if isinstance(val, str) and val:
                        extracted.add(val)
                elif s is not None:
                    extracted.add(str(s))
            source_ids_set = extracted or None
        matched_sources = self._get_matching_sources(
            source.lower() if source and not source_ids else None
        )

        query_emb = self.model.encode(augmented).tolist()

        def _rows_from(collection: Any, collection_name: str) -> list[dict[str, Any]]:
            results = collection.query(
                query_embeddings=[query_emb],
                n_results=retrieve_k,
                include=["documents", "metadatas", "distances"],
            )
            rows: list[dict[str, Any]] = []
            for i in range(len(results["ids"][0])):
                doc = results["documents"][0][i]
                meta = results["metadatas"][0][i] or {}
                distance = results["distances"][0][i]
                score = 1 - distance

                result_source = meta.get("source", "")
                if source_ids_set:
                    if result_source not in source_ids_set:
                        continue
                elif source:
                    sl = result_source.lower()
                    sf = source.lower()
                    if sf not in sl and sl not in sf:
                        continue

                if technique:
                    t_str = meta.get("mitre_techniques", "")
                    if technique.upper() not in t_str.upper():
                        continue
                if platform:
                    p_str = meta.get("platform", "")
                    if platform.lower() not in p_str.lower():
                        continue

                rows.append({
                    "id": str(results["ids"][0][i]),
                    "collection": collection_name,
                    "rank": 0,
                    "score": round(score, 3),
                    "source": result_source or "unknown",
                    "mitre_techniques": meta.get("mitre_techniques", ""),
                    "platform": meta.get("platform", ""),
                    "title": meta.get("title", ""),
                    "text": doc[:MAX_TEXT_LENGTH],
                })
            return rows

        rows = _rows_from(self.collection, "vendor")
        if self.delta_collection is not None and self.delta_collection.count() > 0:
            rows.extend(_rows_from(self.delta_collection, "local"))
        formatted = merge_search_rows(rows, top_k)

        return {
            "results": formatted,
            "source_filter": source.lower() if source and not source_ids else None,
            "source_ids": list(source_ids_set) if source_ids_set else None,
            "matched_sources": matched_sources if source and not source_ids else None,
        }

    def get_stats(self) -> dict[str, Any]:
        if not self._loaded:
            self.load()
        src = self._embed_source or resolve_embedding_source()
        delta = delta_stats(self.index_dir)
        return {
            "document_count": self.collection.count(),
            "searchable_document_count": self.collection.count() + int(delta.get("count") or 0),
            "source_count": len(self.available_sources),
            "sources": self.available_sources,
            "model": src["model_id"],
            "model_load_path": src["load_path"],
            "model_source": src["source"],
            "local_files_only": src["local_files_only"],
            "delta": delta,
        }


_global_index: RAGIndex | None = None


def _get_index() -> RAGIndex:
    global _global_index
    if _global_index is None:
        _global_index = RAGIndex()
    return _global_index


def do_forensic_rag_search(
    query: str,
    top_k: int = 10,
    source: str = "",
    source_ids: list[str] | None = None,
    technique: str = "",
    platform: str = "",
    audit: AuditWriter | None = None,
    alias: str = "",
) -> dict[str, Any]:
    """Shared RAG-search core (WP 10.53) used by both the MCP tool and the
    context-engineering backbone binding. Same implementation, no drift.

    The optional ``alias`` is the model-facing tool name (``rag_search``);
    the canonical audit tool name stays ``forensic_rag_search``.
    """
    available, msg = _check_rag_available()
    if not available:
        return {"error": msg}

    from nexus.audit import resolve_examiner

    params: dict[str, Any] = {"query": query[:200], "top_k": top_k}
    if alias:
        params["alias"] = alias
    audit_id = audit.log(
        tool="forensic_rag_search",
        params=params,
        result_summary={"status": "searched"},
    ) if audit else None

    idx = _get_index()
    try:
        result = idx.search(
            query=query,
            top_k=top_k,
            source=source or None,
            source_ids=source_ids,
            technique=technique or None,
            platform=platform or None,
        )
        response: dict[str, Any] = {
            "status": "ok",
            "query": query,
            "results": result.get("results", []),
            "audit_id": audit_id or (audit.last_audit_id if audit else "") or "",
            "examiner": resolve_examiner(),
            "caveats": [
                "Search results are semantic (vector) matches, not exact keyword matches",
                "Relevance scores above 0.85 are excellent; 0.75-0.84 are good",
            ],
            "interpretation_constraint": "Scores are cosine similarity (0-1). Higher is better.",
        }
        if alias:
            response["alias"] = alias
        if result.get("matched_sources"):
            response["matched_sources"] = result["matched_sources"]
        if result.get("source_filter"):
            response["source_filter_applied"] = result["source_filter"]
        return response
    except FileNotFoundError as e:
        return {"status": "error", "query": query, "error": str(e)}
    except Exception as e:
        logger.exception("RAG search failed")
        return {"status": "error", "query": query, "error": f"Search failed: {e}"}


def register_tools(server: FastMCP, audit: AuditWriter):
    @server.tool()
    def forensic_rag_search(
        query: str,
        top_k: int = 10,
        source: str = "",
        source_ids: list[str] | None = None,
        technique: str = "",
        platform: str = "",
    ) -> list:
        """Semantic search across the forensic knowledge base (22K+ records).

        Vendor bundle: Sigma rules, MITRE ATT&CK, Atomic Red Team, Splunk,
        KAPE, Velociraptor, LOLBAS, GTFOBins. Local registry delta: Insider
        Threat Matrix, ATT&CK v19 detection strategies, ATLAS, MBC capa
        mappings. Hits are tagged with ``collection`` (vendor/local).

        Examples:
            forensic_rag_search("credential dumping detection")
            forensic_rag_search("T1003", technique="T1003")
            forensic_rag_search("lateral movement", platform="windows")
            forensic_rag_search("sigma rules for powershell", source="sigma")

        Args:
            query: Natural language search query (e.g. 'credential dumping detection')
            top_k: Number of results (default: 10, max: 50)
            source: Filter by source name (e.g. 'sigma')
            source_ids: Exact source IDs to filter (takes precedence over source)
            technique: Filter by MITRE technique ID (e.g. 'T1003')
            platform: Filter by platform (windows, linux, macos)
        """
        return do_forensic_rag_search(
            query=query,
            top_k=top_k,
            source=source,
            source_ids=source_ids,
            technique=technique,
            platform=platform,
            audit=audit,
        )

    @server.tool()
    def forensic_rag_status() -> dict:
        """Check RAG index status and statistics."""
        available, msg = _check_rag_available()
        if not available:
            return {"status": "unavailable", "message": msg}

        idx_dir = _get_index_dir()
        chroma_path = idx_dir / "chroma"
        if not chroma_path.exists():
            return {"status": "not_initialized", "records": 0}

        idx = _get_index()
        try:
            stats = idx.get_stats()
            return {
                "status": "ready",
                **stats,
                "bundle": _rag_bundle_metadata(idx_dir),
            }
        except Exception as e:
            return {"status": "error", "error": str(e)}

    @server.tool()
    def forensic_rag_rebuild(
        data_dir: str = "",
        collection: str = "",
        prune: bool = True,
        allow_model_mismatch: bool = False,
    ) -> dict:
        """Build/refresh the LOCAL RAG delta from generated JSONL sources.

        Reads ``~/.nexus/data/rag/sources/local/*.jsonl`` (generate them with
        ``nexus data build-rag-delta``), embeds with the SAME model the query
        path uses, and upserts into a separate collection
        (``ir_knowledge_extra``). The downloaded vendor bundle is never
        modified - search merges both and tags each hit with its collection.
        Safe to re-run: deterministic ids update in place; docs removed from
        the sources are pruned (scoped to the delta collection only). The
        delta is created in the vendor index's distance space (cosine) and a
        build is refused if the index records a different embedding model.

        Args:
            data_dir: Optional folder/file of JSONL sources (default:
                ``<index>/sources/local``)
            collection: Delta collection name (default: ir_knowledge_extra)
            prune: Drop delta docs whose ids are no longer in the sources
            allow_model_mismatch: Bypass the index-model guard (only when
                deliberately rebuilding the whole index with a new model)
        """
        available, msg = _check_rag_available()
        if not available:
            return {"status": "failed", "error": msg}

        idx_dir = _get_index_dir()
        audit_id = audit.log(
            tool="forensic_rag_rebuild",
            params={
                "data_dir": data_dir,
                "collection": collection,
                "prune": prune,
                "allow_model_mismatch": allow_model_mismatch,
            },
            result_summary={"status": "building"},
        )
        try:
            with _REBUILD_LOCK:
                result = rebuild_local_index(
                    idx_dir,
                    data_dir=data_dir or None,
                    collection=collection or DELTA_COLLECTION,
                    prune=prune,
                    allow_model_mismatch=allow_model_mismatch,
                )
        except Exception as exc:  # noqa: BLE001 — report, never crash the server
            audit.log(
                tool="forensic_rag_rebuild_error",
                params={"data_dir": data_dir},
                result_summary={"error": str(exc)[:200]},
            )
            return {"status": "failed", "error": str(exc)[:400]}
        # An already-loaded index holds the old delta handle: refresh it so
        # the new docs are searchable without a server restart.
        if result.get("status") == "ok" and _global_index is not None and _global_index.is_loaded:
            try:
                result["search_visible"] = _global_index.refresh_delta()
            except Exception as exc:  # noqa: BLE001
                logger.warning("delta refresh after rebuild failed: %s", exc)
                result["search_visible"] = False
        result["audit_id"] = audit_id or audit.last_audit_id or ""
        return result

    @server.tool()
    def forensic_rag_download(tag: str = "latest", force: bool = False) -> dict:
        """Download the pre-built RAG index from GitHub releases.

        **Non-destructive by default.** If an index is already installed this
        returns ``skipped`` without touching it or reaching the network; an
        existing index can only be replaced with ``force=True`` (CLI:
        ``nexus data download-rag --force``). A forced swap rebuilds the local
        registry delta from ``sources/local`` afterwards, so a vendor update
        can never silently drop our 1,832-doc delta again (2026-09-28: a
        download overlay replaced the Chroma store and lost
        ``ir_knowledge_extra``).

        Args:
            tag: Release tag (default: 'latest', or a specific tag).
            force: Replace an installed index.
        """
        dest = _get_index_dir()
        installed = (dest / "chroma").is_dir() or (dest / "metadata.json").is_file()
        if installed and not force:
            existing: dict[str, Any] = {}
            with contextlib.suppress(Exception):
                existing = delta_stats(dest)
            audit.log(
                tool="forensic_rag_download",
                params={"tag": tag, "force": False},
                result_summary={"status": "skipped", "reason": "index present"},
            )
            return {
                "status": "skipped",
                "reason": "a RAG index is already installed",
                "index_dir": str(dest),
                "delta": existing,
                "hint": (
                    "force=True replaces the vendor bundle; the local registry "
                    "delta is rebuilt automatically after a forced swap"
                ),
            }

        available, msg = _check_rag_available()
        if not available:
            return {"status": "failed", "error": msg}

        audit.log(
            tool="forensic_rag_download",
            params={"tag": tag, "force": force},
            result_summary={"status": "downloading"},
        )

        dest.mkdir(parents=True, exist_ok=True)
        delta_before = delta_stats(dest)

        print(f"Fetching release info from {_release_repo()}...")
        try:
            if tag == "latest":
                release = _fetch_latest_release()
            else:
                headers = _github_headers()
                url = f"https://api.github.com/repos/{_release_repo()}/releases/tags/{tag}"
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=30) as resp:
                    release = json.loads(resp.read())
        except Exception as e:
            return {"status": "failed", "error": f"Failed to fetch release: {e}"}

        tag_name = release.get("tag_name", tag)
        print(f"Release: {tag_name}")

        temp_dir = Path(tempfile.mkdtemp(prefix="rag-index-"))
        try:
            for asset_name in _ASSETS:
                url = None
                for a in release.get("assets", []):
                    if a["name"] == asset_name:
                        url = a["url"]
                        break
                if not url:
                    continue
                try:
                    _download_asset(url, temp_dir / asset_name)
                except Exception as e:
                    return {"status": "failed", "error": f"Download failed: {e}"}

            if not _verify_checksums(temp_dir):
                return {"status": "failed", "error": "Checksum verification failed"}

            bundle = temp_dir / "rag-index.tar.zst"
            if bundle.exists():
                print("Extracting bundle...")
                _extract_bundle(bundle, dest)

            if not _verify_index(dest):
                return {"status": "failed", "error": "Index verification failed"}

            print("RAG index installed successfully.")
            # The bundle replaced the on-disk index. Rebuild the local registry
            # delta immediately (from sources/local) so a vendor update never
            # drops ir_knowledge_extra, then reset the singleton so the next
            # call serves the new store, and report both honestly.
            global _global_index
            _global_index = None
            rebuild_result: dict[str, Any] = {}
            local_src = _local_sources_dir(dest)
            if not local_src.exists():
                with contextlib.suppress(Exception):
                    from nexus.rag.delta import generate_local_sources

                    generate_local_sources(local_src)
            if local_src.exists():
                with _REBUILD_LOCK, contextlib.suppress(Exception):
                    rebuild_result = rebuild_local_index(
                        dest,
                        data_dir=None,
                        collection=DELTA_COLLECTION,
                        prune=True,
                    )
            idx = _get_index()
            stats = idx.get_stats()
            result = {"status": "success", "tag": tag_name, **stats}
            result["delta_before"] = delta_before
            result["delta"] = delta_stats(dest)
            if rebuild_result:
                result["delta_rebuilt"] = {
                    "status": rebuild_result.get("status"),
                    "documents": rebuild_result.get("documents"),
                    "sources": rebuild_result.get("sources"),
                }
            if int(delta_before.get("count") or 0) > 0 and int(result["delta"].get("count") or 0) == 0:
                result["delta_note"] = (
                    "the downloaded bundle replaced the on-disk index and the "
                    "automatic delta rebuild did not restore it; "
                    "re-run forensic_rag_rebuild()"
                )
            return result
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    @server.tool()
    def forensic_rag_list_sources() -> list:
        """List all available knowledge sources in the RAG index."""
        available, msg = _check_rag_available()
        if not available:
            return [{"error": msg}]

        idx = _get_index()
        try:
            if not idx.is_loaded:
                idx.load()
            return sorted(idx.available_sources)
        except FileNotFoundError:
            return []
        except Exception as e:
            return [{"error": str(e)}]
