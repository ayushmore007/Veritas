"""Record lab QUIC traffic to PCAP during testbed runs."""

from __future__ import annotations

import logging
import shutil
import subprocess
import threading
from pathlib import Path

logger = logging.getLogger(__name__)

# Loopback interface names, by platform. QUIC on the testbed is loopback-only, so capturing the
# wrong interface yields an empty PCAP and a silently empty dataset — hence the explicit list.
_LOOPBACK_IFACES_WINDOWS = [
    "Adapter for loopback traffic capture",
    "\\Device\\NPF_Loopback",
    "Loopback Pseudo-Interface 1",
]
_LOOPBACK_IFACES_POSIX = ["lo", "lo0", "any"]


def default_loopback_interfaces() -> list[str]:
    import sys

    return _LOOPBACK_IFACES_WINDOWS if sys.platform.startswith("win") else _LOOPBACK_IFACES_POSIX


class PcapRecorder:
    """Record testbed UDP/QUIC traffic to PCAP (tshark preferred on Windows)."""

    def __init__(self, output_path: Path, ports: list[int], interface: str | None = None) -> None:
        self.output_path = output_path
        self.ports = ports
        self.interface = interface
        self._packets: list = []
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._tshark_proc: subprocess.Popen | None = None
        self._backend = "none"

    @property
    def bpf_filter(self) -> str:
        port_expr = " or ".join(f"port {p}" for p in self.ports)
        return f"udp and ({port_expr})"

    def start(self) -> None:
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        if shutil.which("tshark"):
            if self._start_tshark():
                return
        self._start_scapy()

    def _start_tshark(self) -> bool:
        candidates = [self.interface] if self.interface else default_loopback_interfaces()
        for iface in candidates:
            cmd = [
                "tshark",
                "-i",
                str(iface),
                "-f",
                self.bpf_filter,
                "-w",
                str(self.output_path),
            ]
            try:
                proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            except OSError:
                continue
            # tshark exits immediately on a bad interface; give it a moment and check.
            try:
                proc.wait(timeout=0.6)
                logger.debug("tshark rejected interface %s", iface)
                continue
            except subprocess.TimeoutExpired:
                pass
            self._tshark_proc = proc
            self.interface = str(iface)
            self._backend = "tshark"
            logger.info("Recording PCAP via tshark (%s) -> %s", iface, self.output_path)
            return True
        self._tshark_proc = None
        return False

    def _start_scapy(self) -> None:
        from scapy.all import sniff

        self._stop.clear()

        def _run() -> None:
            try:
                sniff(
                    filter=self.bpf_filter,
                    prn=self._packets.append,
                    store=False,
                    stop_filter=lambda _: self._stop.is_set(),
                )
            except Exception:
                logger.exception("scapy sniff failed — try tshark or manual capture")

        self._thread = threading.Thread(target=_run, name="pcap-recorder", daemon=True)
        self._thread.start()
        self._backend = "scapy"
        logger.info("Recording PCAP via scapy filter=%s", self.bpf_filter)

    def stop(self) -> int:
        if self._backend == "tshark" and self._tshark_proc is not None:
            self._tshark_proc.terminate()
            try:
                self._tshark_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._tshark_proc.kill()
            if self.output_path.is_file():
                size = self.output_path.stat().st_size
                logger.info("tshark wrote %s (%d bytes)", self.output_path, size)
                return max(1, size // 500)  # rough packet estimate for display
            return 0

        if self._backend == "scapy":
            from scapy.all import wrpcap

            self._stop.set()
            if self._thread is not None:
                self._thread.join(timeout=8.0)
            count = len(self._packets)
            if count:
                wrpcap(str(self.output_path), self._packets)
                logger.info("Wrote %d packets to %s", count, self.output_path)
            else:
                logger.warning("No packets captured")
            return count

        return 0