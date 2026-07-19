import os
from core.runner import run
from core.findings import Finding

# path -> what we're looking for in it
_TARGETS = {
    os.path.expanduser("~/.bash_history"): "shell history (may contain typed passwords/commands)",
    os.path.expanduser("~/.git-credentials"): "plaintext git credentials",
    os.path.expanduser("~/.aws/credentials"): "AWS access keys",
    os.path.expanduser("~/.ssh/id_rsa"): "private SSH key",
    os.path.expanduser("~/.ssh/id_ed25519"): "private SSH key",
    "/var/backups": "backup directory - may contain old configs/creds",
}

_SECRET_PATTERNS = ("password=", "passwd=", "PRIVATE KEY", "aws_secret_access_key", "BEGIN RSA")


def check_creds():
    """
    Checks a fixed list of common credential-leak locations.
    Only flags existence + readability, never prints the actual secret
    value - that stays manual, same as the vulndb 'flag don't detail' rule.
    """
    findings = []
    for path, description in _TARGETS.items():
        if os.path.isfile(path) and os.access(path, os.R_OK):
            findings.append(Finding(
                technique="Readable credential file",
                target=path,
                severity="high",
                confidence="likely",
                detected_via="checking common credential file locations",
                reference=description,
                exploit_hint=f"manually inspect: cat {path}",
                remediation=f"tighten permissions on {path} (chmod 600) and rotate any "
                            f"credentials it may contain",
                source_check="creds",
            ))
        elif os.path.isdir(path) and os.access(path, os.R_OK):
            findings.append(Finding(
                technique="Readable sensitive directory",
                target=path,
                severity="medium",
                confidence="needs-manual-check",
                detected_via="checking common sensitive directories",
                reference=description,
                exploit_hint=f"manually inspect: ls -la {path}",
                remediation=f"restrict directory permissions on {path} to root-only "
                            f"(chmod 700) if it holds backups/configs with secrets",
                source_check="creds",
            ))

    # scan env vars for leaked secrets by key name, not value pattern-matching every var
    result = run("env")
    if result.stdout:
        for line in result.stdout.splitlines():
            key = line.split("=")[0].lower()
            if any(word in key for word in ("secret", "password", "token", "apikey", "api_key")):
                findings.append(Finding(
                    technique="Secret in environment variable",
                    target=line.split("=")[0],
                    severity="medium",
                    confidence="needs-manual-check",
                    detected_via="checking environment variables for secrets",
                    exploit_hint="run 'env' manually to see the value",
                    remediation="move this secret out of the environment into a proper "
                                "secrets manager or file with restricted permissions, and "
                                "rotate it since it's been exposed to the process environment",
                    source_check="creds",
                ))
    return findings
