"""Pcap reader adapter.

Reads a pcap or pcapng file produced by tcpdump, mitmproxy's flow export, or
PCAPdroid and yields CaptureEvent objects that the Capture Pipeline can scan
for canaries.

The reader uses the dpkt library (BSD-3-Clause, github.com/kbandla/dpkt) for
pcap parsing. dpkt is chosen over scapy because dpkt is lighter-weight and
does not require privileged access to run. For pcapng files, dpkt falls back
to a minimal reader; apps that dump pcapng with extended options may need
mitmproxy's own flow reader instead.

The reader does not decrypt TLS. Flows captured without the mitmproxy CA cert
installed will appear as encrypted bytes and the scanner will find nothing in
them. The Phase 6 Emulator Setup Guide covers the CA install.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

try:
    import dpkt  # type: ignore
    HAS_DPKT = True
except ImportError:
    HAS_DPKT = False

from .types import CaptureEvent


@dataclass(frozen=True)
class PcapReaderConfig:
    """Config knobs for the pcap reader."""

    only_http: bool = True            # skip non-HTTP flows
    skip_empty_bodies: bool = True    # skip packets with no payload
    source_tag: str = ""              # free-form tag added to every event


class PcapReader:
    """Reads a pcap or pcapng file and yields CaptureEvent objects."""

    def __init__(self, path: str | Path, config: PcapReaderConfig | None = None) -> None:
        if not HAS_DPKT:
            raise RuntimeError(
                "dpkt is not installed. Install with "
                "`uv pip install dpkt` to enable the pcap reader."
            )
        self._path = Path(path)
        if not self._path.exists():
            raise FileNotFoundError(f"pcap file not found: {self._path}")
        self._config = config or PcapReaderConfig()

    # ------------------------------------------------------------------ #
    # Iteration
    # ------------------------------------------------------------------ #

    def __iter__(self) -> Iterator[CaptureEvent]:
        yield from self.events()

    def events(self) -> Iterator[CaptureEvent]:
        """Yield one CaptureEvent per packet whose payload passes the config."""
        source = self._config.source_tag or self._path.name

        with open(self._path, "rb") as fh:
            try:
                pcap = dpkt.pcap.Reader(fh)
            except ValueError:
                fh.seek(0)
                pcap = dpkt.pcapng.Reader(fh)

            for ts, buf in pcap:
                try:
                    event = self._parse_frame(ts, buf, source)
                except Exception:
                    # Malformed frames are skipped quietly. A verbose mode
                    # could log them; for now, tolerate and move on.
                    continue
                if event is not None:
                    yield event

    # ------------------------------------------------------------------ #
    # Frame parsing
    # ------------------------------------------------------------------ #

    def _parse_frame(
        self, ts: float, buf: bytes, source: str
    ) -> CaptureEvent | None:
        """Pull an HTTP payload out of one pcap frame, if present."""
        try:
            eth = dpkt.ethernet.Ethernet(buf)
        except Exception:
            return None

        ip = eth.data
        if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
            return None

        tcp = ip.data
        if not isinstance(tcp, dpkt.tcp.TCP):
            return None

        payload = tcp.data
        if self._config.skip_empty_bodies and not payload:
            return None

        context = self._context_from_ip_tcp(ip, tcp)

        if self._config.only_http and not self._looks_like_http(payload):
            return None

        observed_at = datetime.fromtimestamp(ts, tz=timezone.utc)
        return CaptureEvent(
            source=source,
            context=context,
            payload=payload,
            observed_at=observed_at,
        )

    @staticmethod
    def _context_from_ip_tcp(ip, tcp) -> str:
        """Build a human-readable destination descriptor for the event.

        Example: "10.0.2.2:49152 -> 52.84.1.2:443"
        """
        src = _addr_str(ip.src)
        dst = _addr_str(ip.dst)
        return f"{src}:{tcp.sport} -> {dst}:{tcp.dport}"

    @staticmethod
    def _looks_like_http(payload: bytes) -> bool:
        """Cheap check for HTTP/1.x request or response.

        Returns True if the payload starts with a known HTTP method or an
        HTTP/1.x status line. False for arbitrary binary (including TLS).
        """
        if not payload:
            return False
        first_line = payload.split(b"\r\n", 1)[0]
        http_methods = (
            b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ",
            b"HEAD ", b"OPTIONS ", b"CONNECT ", b"TRACE ",
        )
        if any(first_line.startswith(m) for m in http_methods):
            return True
        if first_line.startswith(b"HTTP/1."):
            return True
        return False


def _addr_str(addr_bytes: bytes) -> str:
    """Render an IPv4 or IPv6 address bytes object as dotted or colon notation."""
    import socket
    if len(addr_bytes) == 4:
        return socket.inet_ntop(socket.AF_INET, addr_bytes)
    if len(addr_bytes) == 16:
        return socket.inet_ntop(socket.AF_INET6, addr_bytes)
    return addr_bytes.hex()
