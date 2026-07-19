import os
import glob
from core.runner import run
from core.findings import Finding

_LOG_GLOBS = [
    "/var/log/auth.log",
    "/var/log/syslog",
    "/var/log/apache2/access.log",
    "/var/log/apache2/error.log",
    "/var/log/nginx/access.log",
    "/var/log/nginx/error.log",
]

_HISTORY_GLOBS = [
    os.path.expanduser("~/.bash_history"),
    os.path.expanduser("~/.zsh_history"),
    os.path.expanduser("~/.mysql_history"),
    os.path.expanduser("~/.python_history"),
    "/root/.bash_history",
]


def check_logs_history():
    """
    Flags readable log files (may leak internal paths/usernames/app behavior)
    and readable history files (may leak typed commands/passwords).
    Never prints file contents - flag only, same rule as vulndb entries.
    """
    findings = []

    for path in _LOG_GLOBS:
        if os.path.isfile(path) and os.access(path, os.R_OK):
            findings.append(Finding(
                technique="Readable log file",
                target=path,
                severity="low",
                confidence="needs-manual-check",
                detected_via="checking log files for read access",
                exploit_hint=f"manually grep for creds/paths: grep -i pass {path}",
                remediation=f"restrict {path} to root/adm group only (chmod 640) - "
                            f"world-readable logs commonly leak internal details",
                source_check="logs_history",
            ))

    for path in _HISTORY_GLOBS:
        if os.path.isfile(path) and os.access(path, os.R_OK):
            # root's own history readable by us is much more interesting than our own
            severity = "high" if path.startswith("/root") else "medium"
            findings.append(Finding(
                technique="Readable shell history",
                target=path,
                severity=severity,
                confidence="needs-manual-check",
                detected_via="checking shell history files for read access",
                exploit_hint=f"manually inspect: cat {path}",
                remediation=f"tighten permissions on {path} (chmod 600) - shell history "
                            f"frequently contains typed passwords and secrets",
                source_check="logs_history",
            ))

    return findings
