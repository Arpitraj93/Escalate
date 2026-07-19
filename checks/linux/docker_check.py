from core.runner import run
from core.findings import Finding

_DOCKER_HINT = (
    "docker run -v /:/mnt --rm -it alpine chroot /mnt sh"
)
_LXD_HINT = (
    "build/import a privileged alpine image, launch it, mount /"
)


def check_docker_group():
    """id -> check if current user is in docker or lxd group."""
    result = run("id")
    findings = []
    if not result.ok:
        return findings

    groups = result.stdout.lower()

    if "docker" in groups:
        findings.append(Finding(
            technique="Docker group membership",
            target="current user in 'docker' group",
            severity="critical",
            confidence="confirmed",
            reference="docker group = root-equivalent",
            detected_via="checking docker group membership",
            exploit_hint=_DOCKER_HINT,
            remediation="remove the user from the docker group unless container "
                        "management is a genuine job requirement - use rootless "
                        "docker or a proxy with granular ACLs instead",
            source_check="docker_group",
        ))

    if "lxd" in groups or "lxc" in groups:
        findings.append(Finding(
            technique="LXD group membership",
            target="current user in 'lxd' group",
            severity="critical",
            confidence="confirmed",
            reference="lxd group = root-equivalent",
            detected_via="checking lxd group membership",
            exploit_hint=_LXD_HINT,
            remediation="remove the user from the lxd/lxc group unless container "
                        "management is a genuine job requirement",
            source_check="docker_group",
        ))

    return findings
