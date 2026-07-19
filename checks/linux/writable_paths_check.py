import os
from core.runner import run
from core.findings import Finding

# fixed list of locations worth checking every time - matches
# "20-Important-Locations" style notes: high-value, low-noise
_IMPORTANT_PATHS = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/cron.d",
    "/etc/crontab",
    "/root",
]


def check_writable_important_paths():
    """Checks a fixed list of high-value paths for write access."""
    findings = []
    for path in _IMPORTANT_PATHS:
        if os.path.exists(path) and os.access(path, os.W_OK):
            severity = "critical" if path in ("/etc/passwd", "/etc/shadow", "/etc/sudoers") else "high"
            findings.append(Finding(
                technique="Writable sensitive path",
                target=path,
                severity=severity,
                confidence="confirmed",
                detected_via="checking sensitive system files for write access",
                exploit_hint=_hint_for(path),
                remediation=f"correct ownership/permissions on {path} (root:root, no "
                            f"group/world write) - this file should never be writable "
                            f"outside root",
                source_check="writable_important_paths",
            ))
    return findings


def _hint_for(path):
    if path == "/etc/passwd":
        return "append a new root UID-0 user entry with a known password hash"
    if path == "/etc/shadow":
        return "overwrite root's password hash directly"
    if path == "/etc/sudoers" or path == "/etc/sudoers.d":
        return "add a NOPASSWD ALL rule for your user"
    return "inspect contents manually for further abuse"


def check_world_writable_root_owned():
    """
    find / -writable -not -path '/proc/*' 2>/dev/null
    -> flag any world-writable file/dir that's owned by root (common miscon).
    """
    findings = []
    result = run(
        "find / -xdev -writable -not -path '/proc/*' -not -path '/tmp/*' "
        "-not -path '/dev/*' -not -path '/run/*' -type f 2>/dev/null | head -50"
    )
    if not result.stdout:
        return findings

    for path in result.stdout.splitlines():
        owner_result = run(f"stat -c '%U' '{path}' 2>/dev/null")
        if owner_result.stdout.strip() == "root":
            findings.append(Finding(
                technique="World-writable root-owned file",
                target=path,
                severity="high",
                confidence="likely",
                detected_via="checking root-owned files for write access",
                exploit_hint=f"inspect if {path} is executed by a root process (service, cron, script)",
                remediation=f"remove world/group write from {path} (chmod o-w,g-w) unless "
                            f"there's a specific, documented reason it's shared",
                source_check="writable_important_paths",
            ))
    return findings
