# network-recon-pcap

**What does the internet try to reach on a freshly hardened server?**
A 10-minute packet capture of *inbound* traffic on my production VPS
(Ubuntu 24.04, ufw `deny incoming`, only SSH open — see
[server-hardening](https://github.com/erem-it/server-hardening)), analysed with a
pure-Python pcap parser. This is reconnaissance seen from the defender's side:
the same picture an attacker's `nmap` builds, but from the packets the scanners leave.

> RU: 10 минут записи входящего трафика на моём сервере и разбор на Python без библиотек:
> какие порты прощупывают сканеры, сколько источников, кто сканирует всё подряд, а кто
> бьёт в одну службу. И почему фаервол с «запретить всё входящее» здесь решает.

## Capture

```bash
# on the server: inbound connection attempts only (TCP SYN without ACK) + UDP, 10 minutes
timeout 600 tcpdump -i ens3 -nn -w recon.pcap \
  'tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0 or udp and not port 53 and not port 123'
```

The `.pcap` file itself is **not published** — it also contains my bot's outbound
traffic and the server's address. The file opens in Wireshark as is; for the numbers
I wrote [`probe_stats.py`](probe_stats.py) (standard library only, parses
Ethernet / IPv4 / IPv6 / TCP / UDP with `struct`).

```bash
python probe_stats.py recon.pcap --server <server-ip> --top 25
```

## Result — 16 Dec 2026, 10 minutes

Full output: [`capture_2026-12-16.md`](capture_2026-12-16.md).

| | |
|---|---:|
| Inbound probes | **744** (75 per minute) |
| Unique source IPs | 218 |
| Distinct ports probed | 616 |
| Sources that hit ≥ 5 ports (sweeping scanners) | 48 |
| Sources that hit exactly 1 port (service-specific bots) | 109 |

Top targets:

| Port | Service | Probes | Sources |
|---|---|---:|---:|
| 3389/tcp | RDP (Windows remote desktop) | 106 | 7 |
| 22/tcp | SSH | 14 | 7 |
| 23/tcp | Telnet (IoT / routers) | 2 | 1 |
| 443, 8080, 8088 /tcp | web panels | 2 each | 1–2 |
| 25/tcp | SMTP (open relays) | 2 | 1 |
| 8848/tcp | Nacos config server | 2 | 1 |
| …600 more | one probe each | | |

## What it means

* **A server with no domain and no ads gets ~75 probes a minute.** Being "too small
  to be a target" doesn't exist — the whole IPv4 space is swept continuously.
* **Two kinds of traffic.** 48 sources sweep many ports (inventory: *what runs
  here?*); 109 sources hit one port only — they already know what they want
  (RDP and SSH credential guessing, Telnet botnets, exposed admin panels).
* **RDP gets 7× more than SSH** in this window — even on a Linux box. Bots don't
  check the OS first; they spray.
* **Why `deny incoming` matters:** every one of those 616 ports would have been an
  answer to a scanner if anything happened to listen there — a debug server on
  `:8000`, Redis without a password, a Docker API on `:2375`. With ufw, those SYNs
  are dropped silently: to `nmap` the ports look **filtered**, not closed, which also
  slows scans down (no RST to work with).
* **SSH is the only door,** and behind it: keys only, `MaxAuthTries 3`, fail2ban,
  `ufw limit`. In the same period after hardening, `auth.log` had **zero**
  "Failed password" lines (vs ~7,500 a day before): bots still connect, see that
  only `publickey` is offered and leave — 8 tried a username in the first 20 minutes.

## Seen from the attacker's side

What a scan of this server reveals (what each layer leaks):

| Layer | What an attacker learns | Mitigation in place |
|---|---|---|
| TCP SYN to 1–65535 | only 22 answers; others silently dropped | ufw default deny |
| SSH banner (plaintext, before encryption) | `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.x` → OS and patch level | unattended-upgrades keeps it patched; the banner is accepted risk |
| SSH auth methods | `publickey` only | password auth off → nothing to brute-force |
| Rate of connections | > 6 in 30 s → dropped | `ufw limit 22/tcp` |

## Tests

```bash
pip install pytest && python -m pytest -q    # builds a synthetic pcap and checks the counts
```

## License

MIT
