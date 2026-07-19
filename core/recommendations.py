STATIC_MANUAL_CHECKS = [
    {
        "label": "Kernel exploit suggestion (cross-check against known LPEs)",
        "command": "wget https://github.com/The-Z-Labs/linux-exploit-suggester/raw/master/linux-exploit-suggester.sh && bash linux-exploit-suggester.sh",
    },
    {
        "label": "Watch for root-run processes/cron in real time (pspy)",
        "command": "./pspy64  (download from github.com/DominicBreuker/pspy releases)",
    },
    {
        "label": "Review unusual/custom (non-package-managed) binaries",
        "command": "dpkg -S /path/to/binary   # if it errors, the binary isn't from a package - inspect it manually",
    },
    {
        "label": "Full process list for anything running as root worth investigating",
        "command": "ps aux | grep root",
    },
    {
        "label": "Installed package/service version sweep beyond the local vulndb",
        "command": "dpkg -l | less   # or rpm -qa on RHEL-based systems",
    },
    {
        "label": "Check mounted filesystems for anything unusual",
        "command": "mount | column -t; cat /proc/mounts",
    },
    {
        "label": "Manual GTFOBins cross-check for any binary the local DB doesn't cover",
        "command": "check https://gtfobins.github.io/ directly for binaries not in gtfobins.json",
    },
    {
        "label": "Review .git directories for exposed source/credentials",
        "command": "find / -maxdepth 6 -name '.git' -type d 2>/dev/null",
    },
]


def get_manual_followups(findings):
    """
    Builds the combined manual-followup list: findings the judge engine
    marked as 'needs-manual-check' (it found something but can't confirm
    exploitability on its own) plus the static checklist above.
    """
    dynamic = [
        {"label": f"{f.technique} -> {f.target}", "command": f.exploit_hint or "inspect manually"}
        for f in findings
        if f.confidence == "needs-manual-check"
    ]
    return dynamic, STATIC_MANUAL_CHECKS
