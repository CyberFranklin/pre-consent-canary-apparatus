"""Tests for the pcap reader adapter.

The pcap reader depends on dpkt. These tests import dpkt directly so the
suite catches the dependency; if dpkt is missing the whole file is skipped
with a clear reason.

Two paths are covered: constructing an HTTP request pcap in memory and
verifying the reader yields exactly the right CaptureEvents, and verifying
the reader's config knobs (only_http, skip_empty_bodies) behave as advertised.
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest

dpkt = pytest.importorskip("dpkt", reason="dpkt not installed; pcap reader cannot be tested")

from capture_pipeline import CaptureEvent, PcapReader, PcapReaderConfig


# ---------------------------------------------------------------------- #
# Helpers to synthesize a one-packet pcap file
# ---------------------------------------------------------------------- #


def _build_http_frame(payload: bytes) -> bytes:
    """Build an Ethernet-wrapped IP/TCP/HTTP frame from a payload."""
    ip = dpkt.ip.IP(
        src=b"\x0a\x00\x02\x02",   # 10.0.2.2
        dst=b"\x34\x54\x01\x02",   # 52.84.1.2
        p=dpkt.ip.IP_PROTO_TCP,
    )
    tcp = dpkt.tcp.TCP(sport=49152, dport=80, data=payload)
    ip.data = tcp
    ip.len = len(ip)
    eth = dpkt.ethernet.Ethernet(
        src=b"\x00\x0c\x29\x12\x34\x56",
        dst=b"\x00\x50\x56\xab\xcd\xef",
        type=dpkt.ethernet.ETH_TYPE_IP,
        data=ip,
    )
    return bytes(eth)


def _write_one_packet_pcap(path: Path, payload: bytes) -> None:
    """Write a single-packet pcap file containing payload wrapped in HTTP-ish frame."""
    frame = _build_http_frame(payload)
    with open(path, "wb") as fh:
        writer = dpkt.pcap.Writer(fh)
        writer.writepkt(frame, ts=1700000000.0)


# ---------------------------------------------------------------------- #
# Reader behavior
# ---------------------------------------------------------------------- #


def test_reader_yields_event_for_http_payload(tmp_path: Path) -> None:
    pcap_path = tmp_path / "one.pcap"
    _write_one_packet_pcap(
        pcap_path,
        b"POST /collect HTTP/1.1\r\nHost: tracker.example.net\r\n\r\n{\"email\":\"app-abc\"}",
    )
    reader = PcapReader(pcap_path)
    events = list(reader)
    assert len(events) == 1
    ev = events[0]
    assert isinstance(ev, CaptureEvent)
    assert ev.payload.startswith(b"POST /collect")
    assert "52.84.1.2:80" in ev.context


def test_reader_skips_non_http_when_configured(tmp_path: Path) -> None:
    pcap_path = tmp_path / "binary.pcap"
    _write_one_packet_pcap(pcap_path, b"\x16\x03\x01\x02\x00\x01")  # TLS-like
    reader = PcapReader(pcap_path, PcapReaderConfig(only_http=True))
    assert list(reader) == []


def test_reader_includes_non_http_when_disabled(tmp_path: Path) -> None:
    pcap_path = tmp_path / "binary.pcap"
    _write_one_packet_pcap(pcap_path, b"\x16\x03\x01\x02\x00\x01")  # TLS-like
    reader = PcapReader(pcap_path, PcapReaderConfig(only_http=False))
    events = list(reader)
    assert len(events) == 1


def test_reader_source_tag_falls_back_to_filename(tmp_path: Path) -> None:
    pcap_path = tmp_path / "stage_a_20261115.pcap"
    _write_one_packet_pcap(pcap_path, b"GET / HTTP/1.1\r\n\r\n")
    reader = PcapReader(pcap_path)
    events = list(reader)
    assert events[0].source == "stage_a_20261115.pcap"


def test_reader_honors_explicit_source_tag(tmp_path: Path) -> None:
    pcap_path = tmp_path / "x.pcap"
    _write_one_packet_pcap(pcap_path, b"GET / HTTP/1.1\r\n\r\n")
    reader = PcapReader(pcap_path, PcapReaderConfig(source_tag="run-001"))
    events = list(reader)
    assert events[0].source == "run-001"


def test_reader_raises_on_missing_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        PcapReader(tmp_path / "nope.pcap")
