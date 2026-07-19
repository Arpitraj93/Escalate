import os
import glob
from core.runner import run
from core.findings import Finding

# app/service config files known to commonly embed plaintext creds -
# flag existence + readability only, never read/print the actual secret
_SECRET_PRONE_CONFIGS = [
    "wp-config.php", "config.php", "database.yml", "settings.py",
    ".env", "docker-compose.yml", "secrets.yml", ".npmrc", ".netrc",
]


def check_ssh_hardening():
    """Reads sshd_config for weak settings - informational, not exploit-ready."""
    findings = []
    result = run("cat /etc/ssh/sshd_config 2>/dev/null")
    if not result.stdout:
        return findings

    for line in result.stdout.splitlines():
        line = line.strip()
        if line.startswith("#") or not line:
            continue
        if line.lower().startswith("permitrootlogin") and "yes" in line.lower():
            findings.append(Finding(
                technique="SSH allows direct root login",
                target="/etc/ssh/sshd_config: PermitRootLogin yes",
                severity="medium",
                confidence="confirmed",
                detected_via="checking SSH root login setting",
                exploit_hint="if root creds/key are ever obtained, direct login is possible - no need to escalate",
                remediation="set 'PermitRootLogin no' (or 'prohibit-password' if root key "
                            "login is genuinely needed) and restart sshd",
                source_check="ssh_hardening",
            ))
        if line.lower().startswith("passwordauthentication") and "yes" in line.lower():
            findings.append(Finding(
                technique="SSH password auth enabled",
                target="/etc/ssh/sshd_config: PasswordAuthentication yes",
                severity="low",
                confidence="confirmed",
                detected_via="checking SSH password authentication setting",
                exploit_hint="password-based auth is brute-forceable/sprayable, unlike key-only",
                remediation="set 'PasswordAuthentication no' and enforce key-based auth "
                            "once all users have keys deployed",
                source_check="ssh_hardening",
            ))
    return findings


def check_authorized_keys_writable():
    """
    Writable authorized_keys for ANY user (not just yourself) = you can
    add your own key and SSH in as that user, including root.
    """
    findings = []
    result = run("find / -xdev -name authorized_keys 2>/dev/null")
    if not result.stdout:
        return findings

    for path in result.stdout.splitlines():
        if os.access(path, os.W_OK):
            findings.append(Finding(
                technique="Writable authorized_keys",
                target=path,
                severity="critical",
                confidence="confirmed",
                detected_via="checking SSH authorized_keys files for write access",
                exploit_hint=f"append your public key to {path}, SSH in as that user directly",
                remediation=f"tighten permissions on {path} (chmod 600, owned by that "
                            f"user only) - authorized_keys should never be group/world writable",
                source_check="authorized_keys",
            ))
    return findings


def check_secret_prone_configs():
    """
    Sweeps common web-root and home-dir locations for config files known
    to embed plaintext credentials. Flags existence/readability only.
    """
    findings = []
    search_roots = ["/var/www", "/opt", "/srv", os.path.expanduser("~")]
    for root in search_roots:
        if not os.path.isdir(root):
            continue
        for name in _SECRET_PRONE_CONFIGS:
            for match in glob.glob(f"{root}/**/{name}", recursive=True)[:5]:
                if os.path.isfile(match) and os.access(match, os.R_OK):
                    findings.append(Finding(
                        technique="Readable app config (commonly has creds)",
                        target=match,
                        severity="high",
                        confidence="needs-manual-check",
                        detected_via="checking common app directories for config files that often contain credentials",
                        exploit_hint=f"manually inspect: cat {match}",
                        remediation=f"restrict {match} to root/service-account only "
                                    f"(chmod 600) and move secrets to environment injection "
                                    f"or a secrets manager instead of the config file itself",
                        source_check="secret_configs",
                    ))
    return findings


def check_kube_and_cloud_configs():
    """Checks for kubeconfig / cloud CLI configs that grant broader access if leaked."""
    findings = []
    targets = {
        os.path.expanduser("~/.kube/config"): "kubeconfig - cluster access if valid",
        os.path.expanduser("~/.docker/config.json"): "docker registry auth",
        os.path.expanduser("~/.azure/credentials"): "Azure CLI credentials",
        os.path.expanduser("~/.config/gcloud/credentials.db"): "GCP credentials",
    }
    for path, description in targets.items():
        if os.path.isfile(path) and os.access(path, os.R_OK):
            findings.append(Finding(
                technique="Readable cloud/orchestration config",
                target=path,
                severity="high",
                confidence="needs-manual-check",
                detected_via="checking cloud and container config files for read access",
                reference=description,
                exploit_hint=f"manually inspect: cat {path}",
                remediation=f"restrict {path} to owner-only (chmod 600) and rotate the "
                            f"credential if this account had broader access than needed",
                source_check="kube_cloud_configs",
            ))
    return findings


def check_fstab_and_pam():
    """/etc/fstab and PAM config writability - both are root-executed on boot/login."""
    findings = []
    for path in ("/etc/fstab", "/etc/pam.d"):
        if os.path.exists(path) and os.access(path, os.W_OK):
            findings.append(Finding(
                technique=f"Writable {path}",
                target=path,
                severity="critical",
                confidence="confirmed",
                detected_via="checking fstab and PAM config for write access",
                exploit_hint="fstab: mount a malicious filesystem at boot | "
                              "pam.d: inject a backdoor auth module",
                remediation=f"tighten permissions on {path} (root:root, no group/world "
                            f"write) - both are trusted, root-executed configuration",
                source_check="fstab_pam",
            ))
    return findings


def check_important_files():
    """Runs the full important-files sweep as one combined check."""
    findings = []
    findings += check_ssh_hardening()
    findings += check_authorized_keys_writable()
    findings += check_secret_prone_configs()
    findings += check_kube_and_cloud_configs()
    findings += check_fstab_and_pam()
    return findings
