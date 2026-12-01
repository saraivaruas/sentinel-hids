# Sentinel — host-based intrusion detection for Linux (HIDS)

[![tests](https://github.com/saraivaruas/sentinel-hids/actions/workflows/tests.yml/badge.svg)](https://github.com/saraivaruas/sentinel-hids/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue)
![Linux](https://img.shields.io/badge/platform-Linux-lightgrey)
![Zero Python dependencies](https://img.shields.io/badge/python%20dependencies-0-brightgreen)

**Sentinel** is an open-source **host-based intrusion detection system (HIDS)** for Linux. It watches **file integrity**, finds **web shells and reverse shells**, **SSH/sudo brute force**, **port scans** and **suspicious processes**, runs **honeypot** decoy ports, temporarily **blocks attackers**, and warns you with **pop-up alert windows** and a local **graphical dashboard**. The engine uses only the Python standard library (no third-party packages); the corner pop-up and the tray icon use GTK (PyGObject) if your system has it, otherwise alerts fall back to `notify-send`. 🇪🇸 [Versión en español](README.md).

![Sentinel dashboard](docs/panel-resumen-oscuro.png)

## What it detects

| Detector | What it does |
|---|---|
| **File integrity (FIM)** | SHA-256 baseline + permissions + owner of `/etc/passwd`, `shadow`, `sudoers`, SSH, PAM, cron, systemd units, `/usr/local/bin`, `authorized_keys`… New/changed/removed files, redirected symlinks, opened permissions and **new SUID/SGID**. Real-time (inotify) watching of whole directories, so it catches the rename-replace used by `useradd`/`vipw`. |
| **Web shells** | New or modified files in web roots (e.g. `/var/www/html`) are scanned for web-shell and reverse-shell signatures (`eval(base64_decode(...))`, `system($_POST…)`, `/dev/tcp/…`, `curl \| sh`). |
| **Live attacks** | Reads the systemd journal: SSH/sudo/su brute force, successful login after failures, remote root and **port scans** (firewall drops). |
| **Honeypots** (optional) | Decoy ports (SSH 2222, Telnet 2323, RDP 3390, VNC 5900, 60009) in an unprivileged, sandboxed process. **Off by default** because they open ports; enable them in *Settings* or with `sudo sentinel senuelos activar`. Whoever connects is logged and blocked. |
| **Host** | New listening ports (or ports that become public), processes running from `/tmp`, deleted binaries, crypto-miners, unexpected keyboard readers, USB devices, kernel modules, new/UID 0/passwordless accounts, hidden processes, new SUID files. |
| **Posture audit** | `sentinel audit`: 16 configuration checks with the fix for each (firewall, SSH, web permissions, kernel parameters, updates, exposed credentials…). |

**PIN protection:** set a PIN in *Settings*; without it Sentinel cannot be stopped, uninstalled, reconfigured, allow-listed or have its integrity baseline accepted. Hashed with PBKDF2, locks out after 5 failures, alerts on every attempt, and keeps watching if someone tries to stop it without the PIN (root can still `kill -9` anything; the PIN closes the normal paths and leaves a trail).

**Response:** attackers are blocked **temporarily** (24 h) with CrowdSec, firewalld, ufw or iptables — never your LAN, loopback or Tailscale. Sentinel **never kills processes or touches your files**.
**Alerts:** private JSONL log, journald, a toast in the bottom-right corner of the screen that closes by itself (optionally a big pop-up window), optional e-mail or phone (ntfy).

## What it blocks and what it only reports

Sentinel **blocks IP addresses, nothing else**. Everything else is detected and reported; it never kills processes or touches your files.

**Blocks an IP for 24 h** (CrowdSec, firewalld, ufw or iptables) after: 5 failed logins in 10 min (SSH/sudo/su), a port scan (12 ports in 60 s from the firewall log, or SYN/UDP/stealth scans seen by packet capture), a SYN flood (>300 attempts in 10 s) or ping flood (>100 in 10 s), or touching a honeypot. Thresholds live in `[auth]` and `[packets]`. It never blocks your LAN, loopback, Tailscale or the allow-list.

**Only reports:** changed/new/deleted system files and new SUID, web shells, remote root or login after many failures, processes from `/tmp` / deleted binaries / miners / trojan ports, new listening ports, keyboard readers, USB, kernel modules, new accounts, firewall changes made outside Sentinel, and Docker-published ports that bypass the firewall.

**Closing ports** is done by the separate **Firewall module** (`sentinel firewall plan | aplicar`, ufw or iptables): it keeps only the ports you configure open (80/443 by default, plus the SSH this host serves), applies changes on trial with automatic rollback, and shows the real exposure in the dashboard.

## Firewall module

Sentinel detects and warns; the **Firewall module** decides which ports stay open. It is configured in `[firewall]` of `sentinel.conf` (or in the dashboard, "Firewall" group) and works with **ufw** or **iptables**:

```bash
sentinel firewall plan                      # shows what would be closed and what would be opened (changes nothing)
sudo sentinel firewall aplicar              # applies it, saving a copy of the rules first
sudo sentinel firewall config allow_tcp 80,443,8443
```

The dashboard shows the **real exposure** (including Docker ports, which bypass the firewall), applies changes **on trial** (if you don't confirm within 90 s it rolls back by itself), lets you limit ports to certain sources (`restrict`), pick a profile (`profile`), and warns you if someone changes the rules outside Sentinel.

By default only **80 and 443** stay open, plus the SSH port if this host serves SSH. SSH connections you make *from* this host to other servers (deployments) are not affected, and nothing is applied if outgoing traffic is blocked.

## Attacker dossiers and packets

When someone attacks, Sentinel doesn't just block them: it **opens a dossier** on that IP and explains it in plain language.

- **Where it comes from:** country, city, company and network (local DB-IP file or the public RIPEstat/RDAP services; `geo_mode` in `[intel]`; offline = nothing leaves your machine).
- **How many attempts and of what kind:** password guessing, trying usernames or keys, port scan, stealth scan, connection flood (SYN flood), ping flood, falling into a honeypot — with the usernames and ports it tried.
- **Packets:** its own network capture (no `tcpdump`, needs root) that looks only at unsolicited traffic — connection attempts, odd packets, pings — and classifies it ("knock-knock", "door slam", "Christmas tree"…). It doesn't store the contents, only who, to which port and of what kind.
- **What Sentinel did:** 24 h block, plus the history of blocks and releases (who and when). You can **release** or **block** an IP from the dashboard or with `sentinel bans unban|ban IP`.
- **Explained simply:** for each item, "what it is", "what it is for" and "is it dangerous?" with a traffic light (🟢 🟡 🔴), plus a "Packets" page with a glossary.

```bash
sentinel attackers                 # list with risk, place and attempts
sentinel attacker 203.0.113.9      # full dossier, explained simply (--tecnico: no explanations)
sentinel packets                   # what a packet is and the latest suspicious ones
sentinel bans ban 203.0.113.9 --horas 24
```

![Attacker dossier](docs/panel-atacantes.png)
![What a packet is](docs/panel-paquetes.png)

Packet capture was verified with real traffic in a container (`tools/prueba_captura_real.py`). It is turned off with `[packets] enabled = no`. Privacy: in online mode the attacker's IP is looked up on RIPEstat/RDAP; dossiers are kept for 90 days.

## Dashboard

Open it from the applications menu ("Sentinel") or with `sentinel ui`, as an application window. It works without internet: it is a local page that only listens on `127.0.0.1` and requires a key stored in `~/.config/sentinel/ui_token`. The browser is never given the key, only a one-time permit; if you close and reopen the dashboard, open it again with `sentinel ui`.

- **Overview:** protection status (Protected, To review, Needs attention, Possible intrusion), events by severity, 24-hour activity, services, most active IPs and live recent events.
- **Events:** history with filters by severity (with counts), module, period and search; each row opens to show its data.
- **Blocks:** blocked IPs with their remaining time and an unblock button; allow-list.
- **Posture:** the host's security score and each finding with its fix command (with a "Copy" button).
- **Settings:** turn honeypots on or off and configure alerts (minimum severity, corner or system notification, seconds visible).
- **Firewall (separate menu group):** *Ports* (real exposure, plan, apply on trial with confirmation) and *Rules and settings* (current rules, open ports, profiles, allowed sources).
- **Actions:** scan now, deep scan, unblock and allow-list. Those that need admin rights ask for your password through the normal system dialog (`pkexec`); the dashboard never runs as root.
- Dark and light themes, and adapted to phones and narrow windows.

Dashboard security: it validates `Host` and `Origin` (against DNS rebinding and CSRF), sends a strict CSP, and all event text — which can come from an attacker — is shown as text, never as HTML. Actions are a closed list with validated values. To see it with sample data without installing anything: `python3 tools/demo_datos.py /tmp/demo` and then `SENTINEL_STATE=/tmp/demo/state SENTINEL_LOG=/tmp/demo/log python3 -m sentinel ui`.

## Optional AI assistant

It explains each detection in plain language and suggests what to do. It **only explains**: it doesn't block, delete or change anything, and its answers can contain mistakes. It ships turned off.

- **Local (default):** uses [Ollama](https://ollama.com) on your machine (`ollama pull llama3.2`); no data leaves it.
- **Cloud API:** with your own key (Anthropic or OpenAI/compatible). Before sending, IPs, e-mails, users, the host name and strings that look like keys are masked.
- Configure it in the dashboard ("AI assistant") or with `sudo sentinel ia configurar --modo local`. Nothing is sent to an AI provider unless you configure it.

## Connector for Claude: so nobody controls your machines without permission

In the dashboard (`sentinel ui`) → **AI assistant** → **Connect with Claude** there is a button for Claude Code and another for Claude Desktop. It can also be done by command, on each machine with Sentinel where you use Claude:

```bash
claude mcp add --scope user sentinel -- sentinel mcp
```

(`sentinel mcp --como-conectar` also explains Claude Desktop.) Then you can ask: "Could someone be controlling my machine?"

Claude can see open sessions, remote-access services that are listening (SSH, remote desktop, AnyDesk…), intrusion signals, events, attackers and the state of the servers added in the dashboard.

Limits, on purpose:
- **Read-only.** It cannot manage machines or change anything. If action is needed, it proposes a command (from a closed list) that you run yourself, with your password and your PIN.
- It opens no ports: Claude starts the connector on your own machine. Other servers are reached over SSH with your keys and a single read-only command.
- IPs, users, the host name, personal paths and keys are masked before they are handed over (`--sin-ocultar` to see them). What Claude reads travels to its provider.
- Claude doesn't watch on its own: it checks when you ask. Continuous monitoring and alerts remain Sentinel's job.

## Install (dependencies are installed for you)

```bash
# Debian/Ubuntu: download the .deb from https://github.com/saraivaruas/sentinel-hids/releases/latest
sudo apt install ./sentinel_*_all.deb         # apt pulls every dependency
sudo ./install.sh                             # Ubuntu/Debian, Fedora/RHEL, Arch, openSUSE (add --dry-run to preview)
./install-gui.sh                              # guided installer with windows (asks for admin authorization in a dialog)
```

Then: `sentinel status`, `sentinel test` (an alert window should pop up), `sentinel audit`, `sentinel ui` (dashboard).

Requires Python ≥ 3.8 and systemd. Tested in CI on Ubuntu 22.04 and 24.04.

## Limits

Not an antivirus. An attacker who already has **root** can stop Sentinel (it makes that harder and alerts if it goes silent; use remote alerts for that case). Web-shell signatures cover common patterns, not advanced obfuscation. Install it on a machine you consider clean: the integrity baseline is taken at install time.

## Contributing

MIT-licensed, contributions welcome — **all changes go through a reviewed Pull Request**; nobody pushes to `main`. See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately: [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 Jorge Luis Saraiva Ruas.

<sub>Keywords: HIDS, host intrusion detection, file integrity monitoring, FIM, web shell detector, honeypot, SSH brute force detection, port scan detection, Linux security, blue team, CrowdSec, ufw, firewalld, systemd, security dashboard, threat detection, incident response.</sub>
