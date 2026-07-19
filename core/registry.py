from checks.linux.sudo_check import check_sudo_version, check_sudo_l
from checks.linux.suid_check import check_suid, check_sgid
from checks.linux.docker_check import check_docker_group
from checks.linux.capabilities_check import check_capabilities
from checks.linux.cron_check import check_cron
from checks.linux.creds_check import check_creds
from checks.linux.version_check import check_versions
from checks.linux.services_check import check_writable_services, check_nfs_exports
from checks.linux.path_hijack_check import check_path_hijack
from checks.linux.writable_paths_check import check_writable_important_paths, check_world_writable_root_owned
from checks.linux.logs_history_check import check_logs_history
from checks.linux.library_hijack_check import check_library_hijacking
from checks.linux.important_files_check import check_important_files
from checks.linux.socket_check import (
    check_writable_sockets, check_abstract_and_root_sockets, check_listening_ports
)

# tier: "quick" = fastest highest-signal, "default" = quick + more,
# "full" = everything. Each tier is a superset of the one before it.
CHECKS = {
    "sudo_version":           {"tier": "quick",   "fn": check_sudo_version, "label": "checking sudo version"},
    "sudo_l":                 {"tier": "quick",   "fn": check_sudo_l, "label": "checking sudo rules (sudo -l)"},
    "suid":                   {"tier": "quick",   "fn": check_suid, "label": "checking for SUID binaries"},
    "docker_group":           {"tier": "default", "fn": check_docker_group, "label": "checking docker/lxd group membership"},
    "capabilities":           {"tier": "default", "fn": check_capabilities, "label": "checking file capabilities"},
    "cron":                   {"tier": "default", "fn": check_cron, "label": "checking cron jobs"},
    "kernel_version_sweep":   {"tier": "default", "fn": check_versions, "label": "checking kernel/openssh/docker/polkit versions"},
    "sgid":                   {"tier": "default", "fn": check_sgid, "label": "checking for SGID binaries"},
    "path_hijack":            {"tier": "default", "fn": check_path_hijack, "label": "checking PATH for hijack opportunities"},
    "writable_important_paths": {"tier": "default", "fn": check_writable_important_paths, "label": "checking sensitive system files for write access"},
    "library_hijack":         {"tier": "default", "fn": check_library_hijacking, "label": "checking for library injection opportunities"},
    "important_files":        {"tier": "default", "fn": check_important_files, "label": "checking SSH config, authorized_keys, and app configs"},
    "writable_sockets":       {"tier": "default", "fn": check_writable_sockets, "label": "checking known dangerous sockets"},
    "unclassified_sockets":   {"tier": "full",    "fn": check_abstract_and_root_sockets, "label": "checking all unix sockets for write access"},
    "listening_ports":        {"tier": "full",    "fn": check_listening_ports, "label": "checking locally listening services"},
    "creds":                  {"tier": "full",    "fn": check_creds, "label": "checking common credential locations"},
    "writable_services":      {"tier": "full",    "fn": check_writable_services, "label": "checking systemd service files for write access"},
    "nfs_exports":            {"tier": "full",    "fn": check_nfs_exports, "label": "checking NFS exports"},
    "logs_history":           {"tier": "full",    "fn": check_logs_history, "label": "checking logs and shell history"},
    "world_writable_root":    {"tier": "full",    "fn": check_world_writable_root_owned, "label": "checking for world-writable root-owned files"},
    # windows checks get their own module set + registered here the same way
    # once you're ready to build that side.
}

_TIER_RANK = {"quick": 0, "default": 1, "full": 2}


def get_checks(only=None, skip=None, tier="default"):
    """
    only:  comma-separated list of check names -> run exactly these
    skip:  comma-separated list of check names -> exclude these
    tier:  'quick' | 'default' | 'full'
    """
    if only:
        names = [n.strip() for n in only.split(",")]
        return {n: CHECKS[n] for n in names if n in CHECKS}

    max_rank = _TIER_RANK.get(tier, 1)
    selected = {
        name: cfg for name, cfg in CHECKS.items()
        if _TIER_RANK.get(cfg["tier"], 1) <= max_rank
    }

    if skip:
        skip_names = {n.strip() for n in skip.split(",")}
        selected = {n: c for n, c in selected.items() if n not in skip_names}

    return selected
