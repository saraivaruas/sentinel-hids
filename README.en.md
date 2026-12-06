# Sentinel — host-based intrusion detection for Linux (HIDS)

[![tests](https://github.com/saraivaruas/sentinel-hids/actions/workflows/tests.yml/badge.svg)](https://github.com/saraivaruas/sentinel-hids/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue)
![Linux](https://img.shields.io/badge/platform-Linux-lightgrey)
![Zero Python dependencies](https://img.shields.io/badge/python%20dependencies-0-brightgreen)

**Sentinel** is an open-source **host-based intrusion detection system (HIDS)** for Linux. It watches **file integrity**, finds **web shells and reverse shells**, **SSH/sudo brute force**, **port scans** and **suspicious processes**, runs **honeypot** decoy ports, temporarily **blocks attackers**, and warns you with **pop-up alert windows** and a local **graphical dashboard**. The engine uses only the Python standard library (no third-party packages); the corner pop-up and the tray icon use GTK (PyGObject) if your system has it, otherwise alerts fall back to `notify-send`. 🇪🇸 [Versión en español](README.md). 🍎 On a Mac? There is a [macOS version in testing](#install-on-macos-new-in-testing).

![Sentinel dashboard](docs/panel-resumen-oscuro.png)

## What it detects

| Detector | What it does |
|---|---|
| **File integrity (FIM)** | SHA-256 baseline + permissions + owner of `/etc/passwd`, `shadow`, `sudoers`, SSH, PAM, cron, systemd units, `/usr/local/bin`, `authorized_keys`… New/changed/removed files, redirected symlinks, opened permissions and **new SUID/SGID**. Real-time (inotify) watching of whole directories, so it catches the rename-replace used by `useradd`/`vipw`. |
| **Web shells** | New or modified files in web roots (e.g. `/var/www/html`) are scanned for web-shell and reverse-shell signatures (`eval(base64_decode(...))`, `system($_POST…)`, `/dev/tcp/…`, `curl \| sh`). |
| **Live attacks** | Reads the systemd journal: SSH/sudo/su brute force, successful login after failures, remote root and **port scans** (firewall drops). |
| **Honeypots** (optional) | Decoy ports (SSH 2222, Telnet 2323, RDP 3390, VNC 5900, 60009) in an unprivileged, sandboxed process. **Off by default** because they open ports; enable them in *Settings* or with `sudo sentinel senuelos activar`. Whoever connects is logged and blocked. Their ports are set in `[honeypot]` of `sentinel.conf` and applied with `sudo sentinel senuelos activar`, which leaves a validated copy in `/etc/sentinel/senuelos.conf` for the unprivileged service. |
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

## Where to get it

| Route | What it installs | Status |
| --- | --- | --- |
| **APT** (Debian, Ubuntu, Mint…) | Everything: engine, dashboard, timers. Signed repository; the repository's `LEEME.txt` has the 4 installation lines. | Ready (`tools/crear-repo-apt.sh`) |
| **Snap** (`sentinel-hids`, *classic*) | Everything, with the snap's services. Requires Canonical's approval for *classic*. | Built and tested in CI |
| **Flatpak** | Only the dashboard, read-only (the engine needs root and Flatpak doesn't allow it). | Built in CI |

**Snap checks:** the snap checks every 30 minutes that the monitor is still beating, like the Linux timer (and cuts, with a warning, any check that gets stuck).

**Removing the snap:** `sudo snap remove sentinel-hids` lifts the IP bans and saves, in `/var/backups/sentinel-cambios-*`, the copies needed to undo Sentinel's changes. With a PIN, first run `sudo sentinel-hids pin verificar` (it grants a 5-minute permission) and then `sudo snap remove sentinel-hids`. Without that step, the PIN can only be asked in a window of your desktop session (if there is one); if it is not entered, the copies are saved but the bans stay in place, because a snap removal cannot be blocked.

Each change is tested by installing, upgrading, removing and purging the `.deb` on Debian 12, Ubuntu 22.04 and Ubuntu 24.04 (`tests/paquete/probar.sh`). Steps to publish to each store (in Spanish): [`packaging/PUBLICAR.md`](packaging/PUBLICAR.md).

## Install (dependencies are installed for you)

Sentinel's engine uses no external Python libraries. What it does need from the system (inotify, notifications, polkit, a blocking engine…) **is installed for you**. There are four ways:

**0. Windowed installer (the most convenient on a desktop).** Double-click `install-gui.sh` (or "Install Sentinel") or run `./install-gui.sh`. A welcome window appears, then one to choose options, the **system authorization window** (where you type your admin password), a progress bar and, at the end, a test alert window and the question of whether to open the dashboard. If something fails it shows the details; if you cancel the authorization nothing changes.

**1. `.deb` package (Ubuntu, Debian, Mint…) — the simplest.** `apt` resolves and downloads the dependencies:

```bash
# Download the .deb from https://github.com/saraivaruas/sentinel-hids/releases/latest
sudo apt install ./sentinel_*_all.deb
```

**2. Installer (Ubuntu/Debian, Fedora/RHEL, Arch, openSUSE).** It detects the distribution, works out what is missing, installs it with `apt`, `dnf`, `pacman` or `zypper`, and then installs Sentinel:

```bash
sudo ./install.sh --dry-run      # first see what it would do, without changing anything
sudo ./install.sh                # installs dependencies + Sentinel, removes v1 (backup in /root/sentinel-v1-respaldo) and starts it
```

**3. Download and install in one step**, from any server where you publish the `.tar.gz` (it checks the fingerprint before installing; without a fingerprint it doesn't install):

```bash
sudo SENTINEL_URL=https://your-server/sentinel-<version>.tar.gz SENTINEL_SHA256=<fingerprint> bash packaging/get-sentinel.sh
```

After installing: `sentinel status`, `sentinel test` (a notification should appear), `sentinel audit` and `sentinel ui` (dashboard).

| Package | Installed if missing | What for |
|---|---|---|
| python3 (≥ 3.8), systemd, procps, iproute2, util-linux | always | base |
| inotify-tools | yes | live file watching |
| libnotify, polkit | yes | desktop alerts and dashboard actions that ask for your password |
| logrotate | yes | log rotation |
| ufw (Debian/Ubuntu) or iptables (others) | only if there is no blocking engine (firewalld is never installed) | block attackers (installed, **not** enabled) |
| lynis | yes (where available) | weekly report |
| CrowdSec | no (optional, [official instructions](https://docs.crowdsec.net/)) | collaborative blocking; if active, Sentinel prefers it |

Blocking engine (`[ban] backend = auto`): CrowdSec → firewalld → ufw (active) → iptables. All with expiry (24 h).

If a package does not exist on your distribution (e.g. inotify-tools and Lynis on RHEL, Rocky or Alma without the EPEL repository), the installer carries on with the rest, tells you which features are left without it and how to enable EPEL; it never enables a repository by itself. Only Python 3 (3.8 or newer) is required.

Installer options: `--si` (don't ask: install what is missing), `--sin-dependencias` (skip dependencies), `--sin-limpiar` (don't touch v1). System packages are only installed if you answer yes at the terminal or pass `--si`: without a terminal (cron, an automatic update) Sentinel is still installed, but the installer only lists what is missing and how to install it.
Uninstall: `sudo apt purge sentinel` or `sudo ./uninstall.sh` (`--todo` also deletes logs and baselines).
Build a release (package + tarball + fingerprints): `packaging/make-release.sh` → `dist/`.

Requires Python ≥ 3.8 and systemd. Tested in CI on Ubuntu 22.04 and 24.04.

## Install on macOS (new, in testing)

The Mac version passes automated tests on macOS 26 (Tahoe) and 15 (Sequoia), Apple Silicon and Intel, **but it has not yet been used on a Mac with a screen**. Try it first on a non-critical machine.

It is not in the Releases yet: it is installed from the `main` branch, with an administrator account.

```bash
xcode-select --install                     # once: Python 3, git and the icon compiler
cd ~
git clone https://github.com/saraivaruas/sentinel-hids.git
cd sentinel-hids
./install-mac.sh --dry-run                 # shows what it would do, without changing anything
sudo ./install-mac.sh                      # installs and starts
```

Check with `sentinel status` and `sudo sentinel test`. The dashboard opens with `sentinel ui` or with the **Sentinel** app (Applications folder); a shield with the status stays in the menu bar. For it to read all folders, give "Full Disk Access" to the program the installer names (System Settings > Privacy & Security).

- **Update:** `cd ~/sentinel-hids && git pull && sudo ./install-mac.sh`
- **Uninstall:** `sudo /opt/sentinel/uninstall-mac.sh` (`--todo` also deletes configuration and logs). When it finishes it tells you one last manual step: remove, with the "−" button in System Settings > Privacy & Security > Full Disk Access, the entry for the Python you gave to Sentinel (if it was the one bundled in `/opt/sentinel`, it now points to a deleted program; if it was a system Python, remove it unless you use it for something else)
- **What differs from Linux:** it uses `launchd`, and `pf` for blocking and for the port firewall (try it first with `sudo sentinel firewall aplicar --probar 120`: it can cut screen or file sharing if you don't allow them), plus Mac-specific hardening measures. The PIN warns if someone stops Sentinel, but macOS does not allow preventing it.
- **`.pkg` installer:** it is built on a Mac with `./packaging/macos/build-pkg.sh` and ships its own Python. Building it needs the release public key in `packaging/release-key.asc` (`SENTINEL_SIN_CLAVE=1` builds a test one, which will not be able to install updates). It is not yet signed with an Apple certificate or published, so macOS will warn when opening it.

The status of each feature is in the [roadmap](ROADMAP.md) (in Spanish).

## Daily use

The command-line verbs are in Spanish, because the project started in Chile: `aplicar` = apply, `senuelos` = decoys, `endurecer` = harden.

| Command | What for |
|---|---|
| `sentinel status` | services, heartbeat, baseline, blocks and latest events |
| `sentinel events --min medium --horas 48` | see events |
| `sentinel scan [--deep]` | scan now (exit code 0 clean, 1 medium, 2 high or critical) |
| `sentinel baseline accept [paths]` | accept a legitimate change as the new baseline |
| `sentinel trabajo iniciar [--horas 4]` / `terminar` | while you make changes, they are accepted without alerting (asks for the PIN, expires by itself) |
| `sentinel excepciones [claude]` | see trusted programs and folders, or add Claude |
| `sentinel historial [borrar]` | see or delete events, attackers and reports |
| `sentinel bans` / `sentinel bans unban IP` | see or remove blocks |
| `sentinel allow ip 203.0.113.7` | allow-list (`ip`, `proc`, `port`, `path`) |
| `sentinel audit` | security posture |
| `sentinel ui` | opens the dashboard |
| `sentinel report --lynis` | HTML report (weekly, automatic) with the Lynis index |
| `sentinel equipo [--enviar] [--rapido]` | full host review with a report; `--aceptar` accepts account and persistence changes as the new baseline (asks for the PIN) |
| `sentinel smtp estado\|configurar\|importar\|probar\|quitar` | e-mail by SMTP for alerts and reports |
| `sentinel equipo --horario 08:00,16:00,23:00` | changes the hours of the host report (asks for the PIN) |
| `sentinel requisitos [--instalar]` | what Sentinel needs and what your host has (✔/✖); offers to install what is missing |
| `sentinel endurecer plan\|aplicar\|revertir [--perfil basico\|recomendado\|estricto]` | guided, reversible hardening |
| `sentinel identidad estado` | MAC and IP in use, whether the host name is sent, and other programs that change them |
| `sudo sentinel identidad activar --cada 2\|desactivar` | changes MAC and IP every so many hours (off by default) |
| `sudo sentinel discrecion` | what gives this host away on the network: name, announcements, ports and ping (read-only) |
| `sudo sentinel discrecion aplicar\|revertir [--solo nombre,anuncios,ping]` | discreet mode: don't send the name, turn off system announcements and don't answer ping · undo it |
| `sudo sentinel identidad retirar\|devolver` | removes scripts, tasks and `macchanger.service` of the old method, with a backup · restores them |
| `sudo sentinel identidad rotar\|restaurar` | new MAC and IP without sending the name (rolls back if it fails) · go back to the factory MAC |

Configuration: `/etc/sentinel/sentinel.conf` (it starts from `etc/sentinel.conf.example`). Logs: `/var/log/sentinel/`.

## How it's built

```
sentinel-monitor (root)  ── live file watching (inotify) · journal · honeypots · host review every 5 min · heartbeat
sentinel-honeypot (user "sentinel", isolated)  ── decoy ports; only writes its own log
sentinel-scan.timer      ── scan every 30 min and a warning if the monitor stops beating
sentinel-report.timer    ── report and Lynis every Monday
```

## Tests

```bash
cd tests && python3 -m unittest discover -s .     # more than 750 tests, ~30 s, no administrator rights needed
```

They include the two v1 bugs: file replacement by rename and extraction of the attacker's IP.

## Fewer false alarms and updates (since 2.12)

After updating to 2.12, each host decides in the dashboard, on the **Exceptions** page:

1. **Trusted programs and folders** (they start empty). The "Add Claude" button configures Claude Code and Claude Desktop.
2. **Work mode**, before installing or changing things on the host.
3. **Automatic updates**, on by default: they only install signed releases (`[update] auto = no` turns them off).

Anyone on an earlier version must update **once** (`sudo apt update && sudo apt install --only-upgrade sentinel`, or the "Update" button in the dashboard); from then on they arrive by themselves.

## Limits

Not an antivirus. An attacker who already has **root** can stop Sentinel (it makes that harder and alerts if it goes silent; use remote alerts for that case). Web-shell signatures cover common patterns, not advanced obfuscation. Install it on a machine you consider clean: the integrity baseline is taken at install time.

## Contributing

MIT-licensed, contributions welcome — **all changes go through a reviewed Pull Request**; nobody pushes to `main`. See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately: [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 Jorge Luis Saraiva Ruas.

<sub>Keywords: HIDS, host intrusion detection, file integrity monitoring, FIM, web shell detector, honeypot, SSH brute force detection, port scan detection, Linux security, blue team, CrowdSec, ufw, firewalld, systemd, security dashboard, threat detection, incident response.</sub>
