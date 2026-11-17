"""Capture Pipeline package.

Public surface used by scripts and notebooks that process capture data. Real
pcap and mitmproxy adapters land in follow-up modules alongside the pure
pipeline logic here.
"""

from .pcap_reader import PcapReader, PcapReaderConfig
from .pipeline import CapturePipeline
from .scanner import CanaryScanner
from .types import CaptureEvent, PipelineReport, ScanResult

__all__ = [
    "CapturePipeline",
    "CanaryScanner",
    "CaptureEvent",
    "PcapReader",
    "PcapReaderConfig",
    "PipelineReport",
    "ScanResult",
]
