import os
from core.runner import run
from core.findings import Finding


def check_writable_services():
    """Finds systemd unit files writable by the current user."""
    findings = []
    result = run("find /etc/systemd/system /lib/systemd/system -type f -name '*.service' 2>/dev/null")
    if not result.stdout:
        return findings

    for path in result.stdout.splitlines():
        if os.access(path, os.W_OK):
            findings.append(Finding(
                technique="Writable systemd service file",
                target=path,
                severity="critical",
                confidence="confirmed",
                detected_via="checking systemd service files for write access",
                exploit_hint=f"edit ExecStart in {path}, restart the service (or wait for reboot)",
                remediation=f"tighten permissions on {path} (root:root, chmod 644) so "
                            f"only root can modify unit files",
                source_check="writable_services",
            ))
    return findings


def check_nfs_exports():
    """/etc/exports with no_root_squash = root on client keeps root on mounted share."""
    findings = []
    result = run("cat /etc/exports 2>/dev/null")
    if not result.stdout:
        return findings

    for line in result.stdout.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "no_root_squash" in line:
            findings.append(Finding(
                technique="NFS export with no_root_squash",
                target=line,
                severity="high",
                confidence="confirmed",
                detected_via="checking NFS exports for no_root_squash",
                exploit_hint="mount the share from an attacker box as root, "
                             "drop a SUID binary, execute it from the target",
                remediation="add 'root_squash' to this export (removes no_root_squash) "
                            "unless the client genuinely needs root parity",
                source_check="nfs_exports",
            ))
    return findings
