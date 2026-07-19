import os
from core.runner import run
from core.findings import Finding

# unix socket path -> what having write access to it gets you
_KNOWN_SOCKETS = {
    "/var/run/docker.sock": (
        "docker -H unix:///var/run/docker.sock run -v /:/mnt --rm -it alpine chroot /mnt sh"
    ),
    "/run/docker.sock": (
        "docker -H unix:///run/docker.sock run -v /:/mnt --rm -it alpine chroot /mnt sh"
    ),
    "/run/containerd/containerd.sock": (
        "ctr -a /run/containerd/containerd.sock run --privileged --mount "
        "type=bind,src=/,dst=/mnt,options=rbind -t docker.io/library/alpine:latest x sh"
    ),
    "/var/run/screen/S-root": "attach to root's screen session (screen -x)",
    "/var/run/docker.pid": "informational only - docker daemon pid file",
}


def check_writable_sockets():
    """
    Checks a fixed list of known-dangerous unix sockets for write access.
    A writable docker/containerd socket is root-equivalent even if the
    current user isn't in the docker/lxd group (misconfigured perms, ACLs,
    or a socket bind-mounted into a container with loose permissions).
    """
    findings = []
    for path, hint in _KNOWN_SOCKETS.items():
        if not os.path.exists(path):
            continue
        if os.access(path, os.W_OK):
            findings.append(Finding(
                technique="Writable privileged unix socket",
                target=path,
                severity="critical",
                confidence="confirmed",
                reference="writable docker/containerd socket = root-equivalent",
                detected_via="checking known dangerous sockets for write access",
                exploit_hint=hint,
                remediation=f"restrict {path} to root/service-group only (chmod 660, "
                            f"correct group ownership) and remove users from that group "
                            f"unless they genuinely need it",
                source_check="sockets",
            ))
    return findings


def check_abstract_and_root_sockets():
    """
    find / -type s -> flags any unix socket file writable by us outside
    the fixed list above. Broader net, lower confidence since we don't
    know what's listening on it without further investigation.
    """
    findings = []
    result = run("find / -xdev -type s 2>/dev/null")
    if not result.stdout:
        return findings

    for path in result.stdout.splitlines():
        path = path.strip()
        if not path or path in _KNOWN_SOCKETS:
            continue
        if os.access(path, os.W_OK):
            findings.append(Finding(
                technique="Writable unix socket (unclassified)",
                target=path,
                severity="medium",
                confidence="needs-manual-check",
                detected_via="checking unix sockets for write access",
                exploit_hint=f"connect to it (socat/nc -U {path}) and see what's listening - "
                              f"could be a privileged daemon's control socket",
                remediation=f"identify what owns {path} and restrict its permissions to "
                            f"the minimum group/user that needs access",
                source_check="sockets",
            ))
    return findings


def check_listening_ports():
    """
    ss -tlnp (falls back to netstat) -> flags TCP ports bound to
    localhost/0.0.0.0 owned by root that this user can potentially reach -
    informational, since exploitability depends entirely on the service.
    """
    findings = []
    result = run("ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null")
    if not result.stdout:
        return findings

    for line in result.stdout.splitlines():
        if "127.0.0.1" not in line and "0.0.0.0" not in line and "*:*" not in line:
            continue
        if "LISTEN" not in line.upper():
            continue
        findings.append(Finding(
            technique="Locally-listening service",
            target=line.strip(),
            severity="info",
            confidence="needs-manual-check",
            detected_via="checking for locally listening services",
            exploit_hint="check what's running here - internal-only admin panels, "
                         "debug ports, and dev servers often skip auth on localhost",
            remediation="bind dev/debug/admin services to 127.0.0.1 only if truly "
                        "local-only, and add auth even for localhost-bound services "
                        "since any local user can reach them",
            source_check="sockets",
        ))
    return findings
