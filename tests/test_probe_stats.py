import socket
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVER = "203.0.113.5"


def frame(src, dst, proto, sport, dport, flags=0x02):
    ip_payload = (struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 0x50, flags, 1024, 0, 0)
                  if proto == 6 else struct.pack("!HHHH", sport, dport, 8, 0))
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(ip_payload), 0, 0, 64, proto, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return b"\x00" * 12 + b"\x08\x00" + ip + ip_payload


def write_pcap(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, fr in enumerate(frames):
            f.write(struct.pack("<IIII", 1000 + i * 60, 0, len(fr), len(fr)) + fr)


def test_counts_only_inbound_probes(tmp_path):
    p = tmp_path / "t.pcap"
    write_pcap(p, [
        frame("198.51.100.1", SERVER, 6, 40000, 22),             # SYN to ssh      -> probe
        frame("198.51.100.1", SERVER, 6, 40001, 3389),           # SYN to rdp      -> probe
        frame("198.51.100.2", SERVER, 6, 40002, 3389),           # SYN to rdp      -> probe
        frame("198.51.100.2", SERVER, 6, 40002, 3389, 0x12),     # SYN-ACK         -> ignored
        frame(SERVER, "192.0.2.9", 17, 50000, 443),              # server's QUIC   -> ignored
        frame("192.0.2.9", SERVER, 17, 443, 50000),              # QUIC reply      -> ignored
        frame("198.51.100.3", SERVER, 17, 1234, 161),            # UDP to snmp     -> probe
    ])
    out = subprocess.run([sys.executable, str(ROOT / "probe_stats.py"), str(p), "--server", SERVER],
                         capture_output=True, text=True, check=True).stdout
    assert "Inbound probes: 4" in out
    assert "| 1 | 3389/tcp | rdp | 2 | 2 |" in out
    assert "161/udp | snmp" in out
