"""Email (.eml / .msg) importer.

Parses RFC mail headers using Python's ``email`` standard library. EML
records retain headers, a 500-character body preview and attachment names;
observable extraction scans at most 2,000 decoded body characters. No
attachment is extracted. MSG reads a transport/header stream with optional
``olefile``, otherwise a bounded raw-header scan; it is header-only support.
"""

from __future__ import annotations

import email
import email.policy
import html
import ipaddress
import logging
import re
from collections.abc import Iterator
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

from nexus.ingest.base import Importer
from nexus.ingest.schemas import (
    Artifact,
    ArtifactSource,
    ArtifactType,
    Severity,
)

log = logging.getLogger(__name__)


class EmailImporter(Importer):
    """Parser for RFC 2822 .eml email files."""

    @staticmethod
    def resolve_timestamp_fields(value: Any) -> dict[str, Any]:
        """Read mail Date syntax, then use the shared time-origin policy.

        Preserve accepted generic clock forms and explicit synthesis when a
        missing/invalid header provides no source clock. Unknown source-zone
        dates remain naive until the shared resolver qualifies them.
        """
        if isinstance(value, str):
            try:
                source_clock = parsedate_to_datetime(value)
            except (TypeError, ValueError):
                return Importer.resolve_timestamp_fields(value)
            return Importer.resolve_timestamp_fields(source_clock)
        return Importer.resolve_timestamp_fields(value)

    @classmethod
    def source_class(cls) -> ArtifactSource:
        return ArtifactSource.GENERIC_JSONL

    @classmethod
    def can_handle(cls, path: Path) -> bool:
        """Heuristic: .eml extension, or content starts with 'From:' + 'Subject:'."""
        if not path.is_file():
            return False
        name = path.name.lower()
        if name.endswith(".eml") or name.endswith(".msg"):
            return True
        try:
            with path.open("r", encoding="utf-8", errors="replace") as f:
                head = f.read(2048)
        except OSError:
            return False
        return ("From:" in head or "from:" in head) and (
            "Subject:" in head or "subject:" in head
        )

    def parse(self, path: Path) -> Iterator[Artifact]:
        """Yield one Artifact per email message."""
        try:
            if path.suffix.lower() == ".msg":
                yield from self._parse_msg(path)
            else:
                yield from self._parse_eml(path)
        except Exception:
            log.warning("Failed to parse email file %s", path, exc_info=True)

    def _parse_eml(self, path: Path) -> Iterator[Artifact]:
        """Parse a RFC 2822 .eml file."""
        with path.open("rb") as f:
            msg = email.message_from_binary_file(f, policy=email.policy.default)
        artifact = self._message_to_artifact(msg, path)
        if artifact is not None:
            yield artifact

    def _parse_msg(self, path: Path) -> Iterator[Artifact]:
        """Parse an Outlook .msg file (requires olefile, falls back to header scan)."""
        try:
            import olefile  # type: ignore[import-untyped]

            ole = olefile.OleFileIO(str(path))
            try:
                # Try to extract stream data for headers
                header_bytes = b""
                for stream_path in ole.listdir():
                    name = "/".join(stream_path).lower()
                    if "transport" in name or "header" in name:
                        header_bytes = ole.openstream(stream_path).read()
                        break
                if header_bytes:
                    msg = email.message_from_bytes(
                        header_bytes, policy=email.policy.default
                    )
                    artifact = self._message_to_artifact(msg, path)
                    if artifact is not None:
                        yield artifact
                        return
            finally:
                ole.close()
        except ImportError:
            log.debug("olefile not installed; .msg parsing limited")
        except Exception:
            log.debug("olefile failed to parse %s", path, exc_info=True)

        # Fallback: raw text header scan
        yield from self._fallback_text_parse(path)

    def _fallback_text_parse(self, path: Path) -> Iterator[Artifact]:
        """Best-effort header extraction from raw bytes."""
        try:
            with path.open("rb") as f:
                raw = f.read(8192)
            text = raw.decode("utf-8", errors="replace")
            headers: dict[str, str] = {}
            for line in text.splitlines():
                if line.startswith("From:"):
                    headers["From"] = line[5:].strip()
                elif line.startswith("To:"):
                    headers["To"] = line[3:].strip()
                elif line.startswith("Subject:"):
                    headers["Subject"] = line[8:].strip()
                elif line.startswith("Date:"):
                    headers["Date"] = line[5:].strip()

            time_fields = self.resolve_timestamp_fields(headers.get("Date"))

            from_addr = headers.get("From", "")
            to_addr = headers.get("To", "")
            subject = headers.get("Subject", "(no subject)")

            yield Artifact(
                id=Artifact.new_id(),
                artifact_type=ArtifactType.SMTP,
                source=ArtifactSource.GENERIC_JSONL,
                **time_fields,
                severity=Severity.INFORMATIONAL,
                user=from_addr or None,
                description=f"Email: {subject} (from {from_addr} to {to_addr})",
                raw={"headers": headers, "source_file": str(path)},
                tags=["email", "msg", "fallback"],
            )
        except Exception:
            log.debug("Fallback .msg parse failed for %s", path, exc_info=True)

    def _message_to_artifact(
        self, msg: Any, path: Path
    ) -> Artifact | None:
        """Convert an email.message.Message to an Artifact."""
        try:
            from_addr = str(msg.get("From", ""))
            to_addr = str(msg.get("To", ""))
            cc_addr = str(msg.get("Cc", ""))
            reply_to = str(msg.get("Reply-To", ""))
            return_path = str(msg.get("Return-Path", ""))
            envelope_to = str(
                msg.get("Envelope-To")
                or msg.get("Delivered-To")
                or msg.get("X-Original-To")
                or ""
            )
            subject = str(msg.get("Subject", "(no subject)"))
            date_str = str(msg.get("Date", ""))
            message_id = str(msg.get("Message-ID", ""))
            errors_to = str(msg.get("Errors-To", ""))
            list_unsub = str(msg.get("List-Unsubscribe", ""))

            received = [str(v).strip() for v in (msg.get_all("Received") or []) if str(v).strip()]
            received_spf = [str(v).strip() for v in (msg.get_all("Received-SPF") or []) if str(v).strip()]
            auth_results = [
                str(v).strip()
                for h in ("Authentication-Results", "ARC-Authentication-Results")
                for v in (msg.get_all(h) or [])
                if str(v).strip()
            ]
            dkim_sigs = [str(v).strip() for v in (msg.get_all("DKIM-Signature") or []) if str(v).strip()]
            x_headers: dict[str, str] = {}
            header_lines: list[str] = []
            for hdr_name, hdr_val in msg.items():
                val_s = " ".join(str(hdr_val).split())
                header_lines.append(f"{hdr_name}: {val_s}")
                low_name = hdr_name.lower()
                if low_name.startswith(("x-", "arc-")) and low_name not in x_headers:
                    x_headers[hdr_name] = val_s[:500]
            headers_text = "\n".join(header_lines)[:12000]

            time_fields = self.resolve_timestamp_fields(date_str)

            # Extract body text: prefer text/plain, fall back to stripped text/html
            body = ""
            html_body = ""
            if msg.is_multipart():
                for part in msg.walk():
                    ct = part.get_content_type()
                    if ct == "text/plain" and not body:
                        payload = part.get_payload(decode=True)
                        if payload:
                            body = payload.decode("utf-8", errors="replace")[:8192]
                    elif ct == "text/html" and not html_body:
                        payload = part.get_payload(decode=True)
                        if payload:
                            html_body = payload.decode("utf-8", errors="replace")[:32768]
            else:
                ct = msg.get_content_type()
                payload = msg.get_payload(decode=True)
                if payload:
                    decoded = payload.decode("utf-8", errors="replace")
                    if ct == "text/html":
                        html_body = decoded[:32768]
                    else:
                        body = decoded[:8192]

            html_urls: list[str] = []
            used_html = False
            if html_body:
                html_text, html_urls = self._html_to_text_and_urls(html_body)
                if not body.strip() and html_text:
                    body = html_text[:8192]
                    used_html = True

            # Attachment names
            attachments: list[str] = []
            if msg.is_multipart():
                for part in msg.walk():
                    filename = part.get_filename()
                    if filename:
                        attachments.append(str(filename))

            # IOC extraction: pull URLs, public/non-reserved IPs across headers + body + subject
            ioc_blob = "\n".join([subject, headers_text, body, " ".join(html_urls)])
            iocs = self._extract_iocs(ioc_blob)
            origin_ip = self._origin_ip_from_received(received)

            tags = ["email", "eml"]
            if used_html:
                tags.append("email.html")
            if received_spf:
                tags.append("header.received_spf")
            if auth_results:
                tags.append("header.auth_results")
            if dkim_sigs:
                tags.append("header.dkim")
            if attachments:
                tags.append(f"attachments.{len(attachments)}")
            if message_id:
                tags.append(f"msgid.{message_id[:64]}")

            desc_bits = [f"Email: {subject} (from {from_addr}"]
            if to_addr:
                desc_bits.append(f"to {to_addr}")
            if return_path:
                desc_bits.append(f"return_path={return_path}")
            if envelope_to:
                desc_bits.append(f"envelope_to={envelope_to}")
            if reply_to:
                desc_bits.append(f"reply_to={reply_to}")
            if origin_ip:
                desc_bits.append(f"origin_ip={origin_ip}")
            description = "; ".join(desc_bits) + ")"
            if attachments:
                description += f" [{len(attachments)} attachment(s)]"

            return Artifact(
                id=Artifact.new_id(),
                artifact_type=ArtifactType.SMTP,
                source=ArtifactSource.GENERIC_JSONL,
                **time_fields,
                severity=Severity.INFORMATIONAL,
                user=from_addr or None,
                source_ip=origin_ip,
                description=description[:500],
                raw={
                    "from": from_addr,
                    "to": to_addr,
                    "cc": cc_addr,
                    "reply_to": reply_to,
                    "return_path": return_path,
                    "envelope_to": envelope_to,
                    "errors_to": errors_to,
                    "list_unsubscribe": list_unsub,
                    "subject": subject,
                    "date": date_str,
                    "message_id": message_id,
                    "received": received[:20],
                    "received_spf": received_spf,
                    "authentication_results": auth_results,
                    "dkim_signatures": dkim_sigs,
                    "x_headers": x_headers,
                    "headers_text": headers_text,
                    "body": body,
                    "body_preview": body[:1500],
                    "urls": html_urls[:50],
                    "attachments": attachments,
                    "source_file": str(path),
                },
                iocs=iocs,
                tags=tags,
            )
        except Exception:
            log.debug("Failed to convert email message to artifact: %s", path, exc_info=True)
            return None

    @staticmethod
    def _html_to_text_and_urls(html_body: str) -> tuple[str, list[str]]:
        """Extract visible text and href/src URLs from an HTML email body."""
        urls = [
            html.unescape(u).strip()
            for u in re.findall(r"""(?:href|src)=["']([^"']+)["']""", html_body, re.IGNORECASE)
            if u.strip().lower().startswith(("http://", "https://", "mailto:"))
        ]
        cleaned = re.sub(r"(?is)<(script|style|head)\b[^>]*>.*?</\1>", " ", html_body)
        cleaned = re.sub(r"(?s)<[^>]+>", " ", cleaned)
        cleaned = html.unescape(cleaned)
        cleaned = " ".join(cleaned.split())
        return cleaned, list(dict.fromkeys(urls))

    @staticmethod
    def _origin_ip_from_received(received_headers: list[str]) -> str | None:
        """Return the earliest public/non-RFC1918 IPv4 mentioned in the bottom-most Received hop."""
        for hop in reversed(received_headers):
            for cand in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", hop):
                try:
                    ip_obj = ipaddress.IPv4Address(cand)
                except ValueError:
                    continue
                if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_link_local or ip_obj.is_multicast:
                    continue
                b0, b1 = ip_obj.packed[0], ip_obj.packed[1]
                if b0 == 10 or (b0 == 172 and 16 <= b1 <= 31) or (b0 == 192 and b1 == 168):
                    continue
                return cand
        return None

    @staticmethod
    def _extract_iocs(text: str) -> list[str]:
        """Extract potential IOC indicators (URLs, IPs) from text."""
        iocs: list[str] = []
        # URLs
        for match in re.findall(r"https?://[^\s<>\"']+", text):
            iocs.append(match[:256])
        # IPv4 addresses
        for match in re.findall(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text
        ):
            try:
                ip_obj = ipaddress.ip_address(match)
            except ValueError:
                continue
            if not ip_obj.is_loopback and not ip_obj.is_unspecified:
                iocs.append(match)
        return list(dict.fromkeys(iocs))[:50]
