"""Linux syslog importer.

Parses both RFC 3164 (BSD syslog) and RFC 5424 (modern syslog) formats.
Common locations: /var/log/syslog, /var/log/messages, /var/log/daemon.log.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from pathlib import Path

from nexus.ingest.base import Importer, raw_log_record
from nexus.ingest.schemas import (
    Artifact,
    ArtifactSource,
    ArtifactType,
    NetworkProtocol,
    Severity,
)

log = logging.getLogger(__name__)

_UFW_ACTION_RE = re.compile(r"\[UFW\s+([A-Z]+)\]", re.IGNORECASE)
_KV_FIELD_RE = re.compile(r"\b(SRC|DST|SPT|DPT|PROTO|IN|OUT)=(\S+)")


class SyslogImporter(Importer):
    """Parser for RFC 3164 / RFC 5424 syslog files."""

    # RFC 3164: "Jan 15 12:34:56 host process[pid]: message"
    RFC3164_RE = re.compile(
        r"^(?P<ts>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[\w./()\-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
    )
    # RFC 5424: "<165>1 2003-08-24T05:14:15.000003-07:00 host process 1234 ID47 - message"
    RFC5424_RE = re.compile(
        r"^<\d+>\d+\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<proc>\S+)\s+(?P<pid>\S+)\s+(?P<mid>\S+)\s+(?P<sd>\S+)\s+(?P<msg>.*)$"
    )

    @classmethod
    def source_class(cls) -> ArtifactSource:
        return ArtifactSource.SYSLOG

    @classmethod
    def can_handle(cls, path: Path) -> bool:
        """Recognize RFC 3164/5424 content regardless of the log's basename."""
        if not path.is_file():
            return False
        try:
            with path.open("r", encoding="utf-8", errors="replace") as f:
                lines = []
                for _ in range(20):
                    line = f.readline()
                    if not line:
                        break
                    if line.strip():
                        lines.append(line)
        except OSError:
            return False
        if not lines:
            return False

        def is_syslog(line: str) -> bool:
            return bool(cls.RFC3164_RE.match(line) or cls.RFC5424_RE.match(line))

        if not is_syslog(lines[0]):
            return False
        shaped = sum(1 for line in lines if is_syslog(line))
        return shaped * 2 > len(lines)

    def parse(self, path: Path) -> Iterator[Artifact]:
        """Yield one Artifact per syslog line."""
        for number, line in self.read_lines(path):
            artifact = self._line_to_artifact(line)
            if artifact is not None:
                artifact.raw = raw_log_record(path, number, line)
                yield artifact

    def _line_to_artifact(self, line: str) -> Artifact | None:
        """Map a single syslog line to an Artifact."""
        m = self.RFC5424_RE.match(line)
        if m:
            return self._build_artifact(
                m.group("ts"),
                m.group("host"),
                m.group("proc"),
                m.group("pid"),
                m.group("msg"),
                raw_line=line,
            )
        m = self.RFC3164_RE.match(line)
        if m:
            return self._build_artifact(
                m.group("ts"),
                m.group("host"),
                m.group("proc"),
                m.group("pid"),
                m.group("msg"),
                raw_line=line,
            )
        return None

    def _build_artifact(
        self,
        ts_str: str,
        host: str,
        proc: str,
        pid: str | None,
        msg: str,
        *,
        raw_line: str,
    ) -> Artifact:
        """Build an Artifact from parsed syslog fields."""
        time_fields = self.resolve_timestamp_fields(ts_str)
        # Guess type from proc name
        proc_lower = proc.lower()
        artifact_type = ArtifactType.UNKNOWN
        if any(x in proc_lower for x in ("sshd", "login", "sudo", "su", "auth")):
            artifact_type = ArtifactType.AUTH
        elif any(x in proc_lower for x in ("kernel", "kworker", "network")):
            artifact_type = ArtifactType.NETWORK
        elif any(x in proc_lower for x in ("crond", "cron", "systemd")):
            artifact_type = ArtifactType.PROCESS
        # Severity from syslog priority or message keywords
        severity = Severity.INFORMATIONAL
        msg_lower = msg.lower()
        if "error" in msg_lower or "fail" in msg_lower or "denied" in msg_lower:
            severity = Severity.MEDIUM
        if "critical" in msg_lower or "panic" in msg_lower:
            severity = Severity.CRITICAL
        if "warning" in msg_lower or "warn" in msg_lower:
            severity = Severity.LOW

        tags = ["syslog", f"proc.{proc_lower}"]
        source_ip: str | None = None
        dest_ip: str | None = None
        source_port: int | None = None
        dest_port: int | None = None
        protocol: NetworkProtocol | None = None
        action: str | None = None

        kv = dict(_KV_FIELD_RE.findall(msg))
        if kv.get("SRC") and kv.get("DST"):
            artifact_type = ArtifactType.NETWORK
            source_ip = kv["SRC"]
            dest_ip = kv["DST"]
            if kv.get("SPT", "").isdigit():
                source_port = int(kv["SPT"])
            if kv.get("DPT", "").isdigit():
                dest_port = int(kv["DPT"])
            proto_raw = (kv.get("PROTO") or "").strip().lower()
            proto_map = {
                "tcp": NetworkProtocol.TCP,
                "udp": NetworkProtocol.UDP,
                "icmp": NetworkProtocol.ICMP,
            }
            if proto_raw in proto_map:
                protocol = proto_map[proto_raw]
            elif proto_raw:
                protocol = NetworkProtocol.UNKNOWN
            m_act = _UFW_ACTION_RE.search(msg)
            if m_act:
                act_kw = m_act.group(1).strip().lower()
                action = f"ufw_{act_kw}"
                tags.extend(["ufw", action])

        return Artifact(
            id=Artifact.new_id(),
            artifact_type=artifact_type,
            source=ArtifactSource.SYSLOG,
            **time_fields,
            severity=severity,
            host=host,
            source_ip=source_ip,
            source_port=source_port,
            dest_ip=dest_ip,
            dest_port=dest_port,
            protocol=protocol,
            action=action,
            process_name=proc,
            process_id=int(pid) if pid and pid.isdigit() else None,
            description=msg[:500],
            raw={"line": raw_line},
            tags=tags,
        )
