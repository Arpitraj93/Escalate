# Escalate

A local Linux privilege escalation checker that doesn't just dump raw enumeration output — it judges every finding against local vulnerability and GTFOBins databases, scores it by severity and confidence, and tells you exactly how it found it, how to exploit it, and how to fix it.

Built this because most privesc scripts hand you a wall of text and leave the thinking to you. Escalate does the cross-referencing itself.

```
███████╗███████╗ ██████╗ █████╗ ██╗      █████╗ ████████╗███████╗
██╔════╝██╔════╝██╔════╝██╔══██╗██║     ██╔══██╗╚══██╔══╝██╔════╝
█████╗  ███████║██║     ███████║██║     ███████║   ██║   █████╗  
██╔══╝  ╚════██║██║     ██╔══██║██║     ██╔══██║   ██║   ██╔══╝  
███████╗███████║╚██████╗██║  ██║███████╗██║  ██║   ██║   ███████╗
╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝   ╚═╝   ╚══════╝
              Linux Privilege Enumeration Tool
```

## Why this exists

Every finding Escalate reports comes with three things, not just one:

- **found via** — the actual check it ran, in plain English
- **try** — a real exploit command or pointer, not a vague hint
- **fix** — the remediation, so this doubles as a hardening checklist for defenders

That third one matters. This tool is built exploit/detect/defense from the ground up, not just an attacker's checklist.

## Features

- **Tiered scanning** — `--quick` for the fastest high-signal checks, default tier for a balanced run, `--full` for everything including noisier/manual-review findings
- **Target specific checks** — `--only sudo_l,cron` or exclude some with `--skip creds`
- **Local judgment engine** — cross-references findings against `data/vulndb.json` (known-vulnerable versions) and `data/gtfobins.json` (SUID/sudo binary bypasses), deduped and severity-sorted
- **14 Linux check modules** covering:
  - SUID/SGID binaries vs GTFOBins
  - sudo version + `sudo -l` rule abuse
  - Dangerous file capabilities
  - Cron wildcard injection (with actual writable-directory verification, not just pattern matching) and writable cron targets
  - Docker/LXD group membership
  - Writable/relative `$PATH` entries
  - `LD_PRELOAD`/`LD_LIBRARY_PATH` hijacking
  - Writable systemd services, NFS `no_root_squash` exports
  - Writable sensitive paths (`/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, etc.)
  - Writable privileged unix sockets (docker.sock, containerd.sock)
  - SSH hardening (root login, password auth, `authorized_keys` writability)
  - Credential exposure (fixed known locations + environment variables)
  - Readable logs/shell history
  - Kernel/OpenSSH/Docker version sweep
- **Manual follow-up section** — things the tool can't judge automatically (kernel exploit suggesters, `pspy`, process review) so you know what's still worth checking by hand

## Usage

```bash
git clone https://github.com/Arpitraj93/Escalate.git
cd Escalate

python3 escalate.py                    # default tier
python3 escalate.py --quick            # fastest, highest-signal only
python3 escalate.py --full             # every check, including noisier ones
python3 escalate.py --only sudo_l,cron # run specific checks
python3 escalate.py --skip creds       # run everything except specific checks
```

No dependencies beyond Python 3's standard library.

## Sample output

```
[CRITICAL] SUID binary - GTFOBins bypass -> /usr/bin/find
    ref: GTFOBins: find (confirmed)
    found via: checking for SUID binaries
    try: find . -exec /bin/sh -p \; -quit
    fix: remove the SUID bit (chmod -s find) unless it's genuinely required

[CRITICAL] Writable privileged unix socket -> /var/run/docker.sock
    ref: writable docker/containerd socket = root-equivalent (confirmed)
    found via: checking known dangerous sockets for write access
    try: docker -H unix:///var/run/docker.sock run -v /:/mnt --rm -it alpine chroot /mnt sh
    fix: restrict /var/run/docker.sock to root/service-group only, remove users from that group unless genuinely needed
```

## Project structure

```
Escalate/
├── escalate.py              # entry point
├── core/                    # engine: findings, judging, registry, runner - Linux-agnostic
├── checks/
│   ├── linux/                # 14 check modules, one per technique category
│   └── windows/               # reserved for future Windows support
└── data/
    ├── gtfobins.json          # local GTFOBins lookup
    └── vulndb.json            # local CVE/version database
```

## Before you rely on this

Run the checks by hand first. Read up on `sudo -l` abuse, GTFOBins, cron wildcard injection, and the rest of what's covered here and understand *why* each one works before leaning on a tool to find it for you — that's what actually builds the skill. Escalate is faster once you already know what you're looking for; it's a poor substitute for learning it the slow way first.

**Only run this against systems you own or have explicit written authorization to test.** Running privilege escalation enumeration against systems you don't have permission for is illegal in most jurisdictions. Use it in your own lab, on intentionally vulnerable VMs (HackTheBox, TryHackMe, VulnHub), or in an authorized pentest scope — nowhere else.
