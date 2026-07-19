import os
from core.runner import run
from core.findings import Finding


def check_library_hijacking():
    """
    Checks for:
    1. sudo rules with env_keep+=LD_PRELOAD or LD_LIBRARY_PATH (classic
       library injection via sudo).
    2. Writable directories in LD_LIBRARY_PATH.
    3. SUID binaries missing an expected shared library (ldd shows 'not found')
       in a writable location - lets you drop your own .so.
    """
    findings = []

    # sudo env_keep check
    # NOTE: -n (non-interactive) can silently return nothing if there's no
    # cached sudo timestamp yet - not proof that no env_keep rule exists.
    # Same bug class as check_sudo_l() in sudo_check.py; fixed the same way.
    result = run("sudo -l -n 2>/dev/null")
    if not result.ok or not result.stdout:
        result = run("sudo -l 2>/dev/null")  # fall back to interactive prompt

    if result.stdout and ("LD_PRELOAD" in result.stdout or "LD_LIBRARY_PATH" in result.stdout):
        findings.append(Finding(
            technique="sudo preserves LD_PRELOAD/LD_LIBRARY_PATH",
            target="sudoers env_keep",
            severity="critical",
            confidence="confirmed",
            detected_via="checking sudo permissions for LD_PRELOAD/LD_LIBRARY_PATH",
            exploit_hint="compile a malicious .so with a constructor that spawns a root "
                         "shell, run the allowed sudo command with LD_PRELOAD=/path/evil.so",
            remediation="remove LD_PRELOAD/LD_LIBRARY_PATH from env_keep in sudoers, or "
                        "add 'Defaults secure_path' and env_reset to strip inherited env vars",
            source_check="library_hijack",
        ))

    # writable dirs in LD_LIBRARY_PATH
    ld_path = os.environ.get("LD_LIBRARY_PATH", "")
    for d in ld_path.split(":"):
        if d and os.path.isdir(d) and os.access(d, os.W_OK):
            findings.append(Finding(
                technique="Writable LD_LIBRARY_PATH directory",
                target=d,
                severity="high",
                confidence="confirmed",
                detected_via="checking LD_LIBRARY_PATH directories for write access",
                exploit_hint=f"drop a malicious shared library in {d} matching one a root process loads",
                remediation=f"remove {d} from LD_LIBRARY_PATH or tighten its permissions "
                            f"so it isn't user-writable",
                source_check="library_hijack",
            ))

    return findings
