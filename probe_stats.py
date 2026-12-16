"""What does the internet probe on my server? — pcap statistics in pure Python.

Reads a classic libpcap file (tcpdump -w), keeps INBOUND connection attempts
(TCP SYN without ACK, UDP) to the server's address and prints:
  * top destination ports with service names,
  * unique source IPs and the noisiest ones (masked),
  * how many sources hit many ports (= port scanners) vs one port (= targeted bots).

    python probe_stats.py capture.pcap --server 203.0.113.5 [--top 20] [--md]

No third-party libraries: struct-level parsing of Ethernet / IPv4 / IPv6 / TCP / UDP.
"""
from __future__ import annotations

import argparse
import ipaddress
import socket
import struct
from collections import Counter, defaultdict

KNOWN = {  # ports that socket.getservbyport doesn't name well
    22: "ssh", 23: "telnet", 80: "http", 443: "https", 3389: "rdp", 5900: "vnc",
    3306: "mysql", 5432: "postgresql", 6379: "redis", 27017: "mongodb", 9200: "elasticsearch",
    8080: "http-alt", 8443: "https-alt", 8888: "http-alt", 2375: "docker-api", 2376: "docker-tls",
    445: "smb", 139: "netbios", 1433: "mssql", 1521: "oracle", 5060: "sip", 1723: "pptp",
    25: "smtp", 21: "ftp", 110: "pop3", 143: "imap", 161: "snmp", 123: "ntp", 11211: "memcached",
    6443: "kubernetes-api", 10250: "kubelet", 2222: "ssh-alt", 8000: "http-alt", 9090: "prometheus",
    5555: "adb", 7547: "tr-069", 37215: "huawei-upnp", 52869: "realtek-upnp",
}


def service(port: int, proto: str) -> str:
    if port in KNOWN:
        return KNOWN[port]
    try:
        return socket.getservbyport(port, proto)
    except OSError:
        return "?"


def mask(ip: str) -> str:
    a = ipaddress.ip_address(ip)
    return ".".join(ip.split(".")[:3] + ["x"]) if a.version == 4 else ":".join(a.exploded.split(":")[:3]) + "::x"


def packets(path: str):
    """Yield (ts, src, dst, proto, dport, extra) for TCP/UDP packets.
    extra = "SYN without ACK" flag for TCP, source port for UDP."""
    with open(path, "rb") as f:
        magic = f.read(4)
        endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
                  b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}.get(magic)
        if not endian:
            raise SystemExit("not a classic pcap file (pcapng is not supported: tcpdump -w writes pcap)")
        hdr = f.read(20)
        linktype = struct.unpack(endian + "HHiIII", hdr)[5]
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            ts, _, incl, _ = struct.unpack(endian + "IIII", rec)
            data = f.read(incl)
            if linktype == 1:            # Ethernet
                eth = struct.unpack("!H", data[12:14])[0]
                off = 14
                if eth == 0x8100:        # VLAN tag
                    eth, off = struct.unpack("!H", data[16:18])[0], 18
            elif linktype == 113:        # Linux cooked (tcpdump -i any)
                eth, off = struct.unpack("!H", data[14:16])[0], 16
            else:
                continue
            if eth == 0x0800:
                ihl = (data[off] & 0x0F) * 4
                proto = data[off + 9]
                src, dst = socket.inet_ntop(socket.AF_INET, data[off + 12:off + 16]), socket.inet_ntop(socket.AF_INET, data[off + 16:off + 20])
                l4 = off + ihl
            elif eth == 0x86DD:
                proto = data[off + 6]
                src, dst = socket.inet_ntop(socket.AF_INET6, data[off + 8:off + 24]), socket.inet_ntop(socket.AF_INET6, data[off + 24:off + 40])
                l4 = off + 40
            else:
                continue
            if proto == 6 and len(data) >= l4 + 14:
                dport = struct.unpack("!H", data[l4 + 2:l4 + 4])[0]
                flags = data[l4 + 13]
                yield ts, src, dst, "tcp", dport, bool(flags & 0x02) and not flags & 0x10
            elif proto == 17 and len(data) >= l4 + 4:
                sport, dport = struct.unpack("!HH", data[l4:l4 + 4])
                yield ts, src, dst, "udp", dport, sport


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--server", required=True, help="server address; only packets TO it are counted")
    ap.add_argument("--top", type=int, default=20)
    a = ap.parse_args()

    ports, src_ports, src_pk = Counter(), defaultdict(set), Counter()
    first = last = None
    total = 0
    outbound_udp = set()  # (local port, remote ip) of flows the SERVER started
    for ts, src, dst, proto, dport, extra in packets(a.pcap):
        if proto == "udp" and src == a.server:
            outbound_udp.add((extra, dst))
            continue
        if dst != a.server:
            continue
        if proto == "tcp" and not extra:
            continue
        if proto == "udp" and (dport, src) in outbound_udp:
            continue  # a reply (e.g. QUIC from Google to the bot's browser), not a probe
        total += 1
        first, last = first or ts, ts
        ports[(proto, dport)] += 1
        src_ports[src].add((proto, dport))
        src_pk[src] += 1

    minutes = max(1, (last - first) / 60) if first else 1
    print(f"Inbound probes: {total} in {minutes:.1f} min ({total / minutes:.0f}/min)")
    print(f"Unique source IPs: {len(src_pk)}   distinct target ports: {len(ports)}\n")

    print(f"Top {a.top} targeted ports")
    print("| # | Port | Service | Probes | Sources |\n|---:|---|---|---:|---:|")
    srcs_per_port = Counter(p for s in src_ports.values() for p in s)
    for i, ((proto, port), n) in enumerate(ports.most_common(a.top), 1):
        print(f"| {i} | {port}/{proto} | {service(port, proto)} | {n} | {srcs_per_port[(proto, port)]} |")

    scanners = {s for s, p in src_ports.items() if len(p) >= 5}
    single = {s for s, p in src_ports.items() if len(p) == 1}
    print(f"\nSources that probed >= 5 different ports (scanners): {len(scanners)}")
    print(f"Sources that probed exactly 1 port (targeted bots):  {len(single)}")
    ssh_only = sum(1 for s, p in src_ports.items() if p == {("tcp", 22)})
    print(f"  ... of them only SSH (22/tcp): {ssh_only}\n")

    print("Noisiest sources")
    print("| Source | Probes | Ports |\n|---|---:|---:|")
    for s, n in src_pk.most_common(10):
        print(f"| `{mask(s)}` | {n} | {len(src_ports[s])} |")


if __name__ == "__main__":
    main()
