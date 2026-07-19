import os
from core.runner import run
from core.findings import Finding


def check_path_hijack():
    """
    Checks every directory in $PATH for two conditions:
    1. The directory itself is writable by us (we can drop a fake binary
       that shadows a real one earlier in PATH order).
    2. The directory is a non-standard/relative entry (classic PATH abuse
       via cron/scripts calling a bare binary name instead of full path).
    """
    findings = []
    path_dirs = os.environ.get("PATH", "").split(":")

    for i, d in enumerate(path_dirs):
        if not d:
            continue
        if d == "." or not d.startswith("/"):
            findings.append(Finding(
                technique="Relative/current-dir PATH entry",
                target=d if d else "(empty entry)",
                severity="high",
                confidence="confirmed",
                detected_via="checking PATH for relative entries",
                exploit_hint="drop a malicious binary named after a common command "
                             "in your writable working dir - it may execute before the real one",
                remediation="remove '.' and any relative entries from PATH - only "
                            "absolute, admin-controlled directories belong in PATH",
                source_check="path_hijack",
            ))
            continue
        if os.path.isdir(d) and os.access(d, os.W_OK):
            findings.append(Finding(
                technique="Writable directory in PATH",
                target=d,
                severity="critical",
                confidence="confirmed",
                detected_via="checking PATH directories for write access",
                exploit_hint=f"drop a malicious binary in {d} named after a command "
                             f"a root process calls without a full path",
                remediation=f"tighten permissions on {d} (root-owned, not group/world "
                            f"writable) or remove it from PATH if it doesn't need to be there",
                source_check="path_hijack",
            ))
    return findings
