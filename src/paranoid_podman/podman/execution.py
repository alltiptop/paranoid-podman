"""Provider queries, provenance sequencing, Compose delegation, and final execve."""

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import NoReturn

from paranoid_podman.common.environment import sanitized_provider_environment
from paranoid_podman.common.errors import ViolationCategory
from paranoid_podman.common.layout import command_arguments
from paranoid_podman.common.provenance import (
    GUARD_INSTALLATION_ID,
    expected_provenance_output,
    provenance_inspect_format,
)
from paranoid_podman.podman.commands import (
    build_exec_command,
    copy_request,
    start_targets,
    validate_devpod_temporary_file,
)
from paranoid_podman.podman.errors import reject
from paranoid_podman.podman.settings import DEBUG, REAL_PODMAN
from paranoid_podman.podman.validation import validate_container_reference


def debug_exec(cmd: list[str]) -> NoReturn:
    if DEBUG:
        print(
            f"podman-guard: executing provider with {len(cmd) - 1} arguments "
            "(values redacted)",
            file=sys.stderr,
        )
    try:
        os.execve(cmd[0], cmd, sanitized_provider_environment())
    except OSError:
        reject(
            "failed to execute the configured provider",
            category=ViolationCategory.INSTALLATION,
        )


def open_machine_socket(name: str, runtime: Path) -> int:
    """Open the Unix API socket reported for a running Linux Machine."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", name):
        reject("invalid Machine name", category=ViolationCategory.INPUT)
    env = sanitized_provider_environment()
    expected = runtime / "podman" / f"{name}-api.sock"
    try:
        inspection = subprocess.run(
            [REAL_PODMAN, "machine", "inspect", name],
            env=env,
            capture_output=True,
            timeout=30,
            check=True,
        )
        records = json.loads(inspection.stdout)
        if not isinstance(records, list) or len(records) != 1:
            raise ValueError
        record = records[0]
        if (
            record["Name"] != name
            or record["State"] != "running"
            or record["Rootful"] is not False
            or record["ConnectionInfo"]["PodmanSocket"]["Path"] != str(expected)
            or expected.parent.resolve(strict=True) != expected.parent
        ):
            raise ValueError
        return os.open(expected, os.O_PATH | os.O_NOFOLLOW)
    except (
        OSError,
        subprocess.SubprocessError,
        KeyError,
        ValueError,
        TypeError,
        RuntimeError,
    ):
        reject(
            "could not identify a running rootless Machine and its API socket",
            category=ViolationCategory.INSTALLATION,
        )


def execute_machine(name: str, cmd: list[str], targets: tuple[int, ...]) -> NoReturn:
    fd = open_machine_socket(name, Path(f"/run/user/{os.getuid()}"))
    try:
        socket_stat = os.fstat(fd)
        if not stat.S_ISSOCK(socket_stat.st_mode) or socket_stat.st_uid != os.getuid():
            reject(
                "invalid Machine API socket", category=ViolationCategory.INSTALLATION
            )
        # Pin the socket inode across preflight, provenance queries and exec.
        # Replacing the socket at its original path cannot redirect this request.
        route = ["--remote", f"--url=unix:///proc/self/fd/{fd}"]
        result = subprocess.run(
            [REAL_PODMAN, *route, "info", "--format", "{{.Host.Security.Rootless}}"],
            env=sanitized_provider_environment(),
            capture_output=True,
            timeout=30,
            check=True,
            pass_fds=(fd,),
        )
        if result.stdout.strip() != b"true":
            reject(
                "Machine engine must be rootless", category=ViolationCategory.PRIVILEGE
            )
        for index in targets:
            cmd[index] = require_current_policy_container(
                cmd[index], resolve_id=True, route=tuple(route), pass_fds=(fd,)
            )
        os.set_inheritable(fd, True)
        debug_exec([REAL_PODMAN, *route, *cmd[1:]])
    except (OSError, subprocess.SubprocessError):
        reject(
            "could not reach the selected Machine engine",
            category=ViolationCategory.INSTALLATION,
        )
    finally:
        os.close(fd)


def require_current_policy_container(
    reference: str,
    *,
    resolve_id: bool = False,
    route: tuple[str, ...] = (),
    pass_fds: tuple[int, ...] = (),
) -> str:
    """Reject containers that were not created by the current guard policy."""

    command = [
        REAL_PODMAN,
        *route,
        "container",
        "inspect",
        "--format",
        ("{{.ID}}\t" if resolve_id else "") + provenance_inspect_format(),
        reference,
    ]
    try:
        result = subprocess.run(
            command,
            env=sanitized_provider_environment(),
            capture_output=True,
            text=True,
            pass_fds=pass_fds,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        reject(
            "failed to verify existing container provenance",
            category=ViolationCategory.INPUT,
        )
    if result.returncode != 0:
        reject(
            "could not verify existing container provenance",
            category=ViolationCategory.INPUT,
        )
    recorded = result.stdout.rstrip("\n")
    if resolve_id:
        reference, _, recorded = recorded.partition("\t")
        if not re.fullmatch(r"[0-9a-f]{64}", reference):
            reject(
                "could not verify immutable container ID",
                category=ViolationCategory.PROVENANCE,
            )
    if recorded != expected_provenance_output():
        reject(
            "blocked container not created by the current guard policy; "
            "recreate it or use the real Podman deliberately for cleanup",
            category=ViolationCategory.PROVENANCE,
        )
    return reference


def execute_start(argv: list[str], command_index: int) -> NoReturn:
    for target in start_targets(argv, command_index):
        validate_container_reference(target)
        require_current_policy_container(target)
    debug_exec([REAL_PODMAN, *argv])


def execute_exec(argv: list[str], command_index: int) -> NoReturn:
    command = build_exec_command(argv, command_index)
    require_current_policy_container(command.reference)
    debug_exec(command.arguments)


def execute_copy(argv: list[str]) -> NoReturn:
    container, host_path = copy_request(argv)
    require_current_policy_container(container)
    validate_devpod_temporary_file(host_path)
    debug_exec([REAL_PODMAN, *argv])


def execute_compose(arguments: list[str]) -> NoReturn:
    compose_command = command_arguments("compose-guard")
    compose_environment = sanitized_provider_environment()
    compose_environment["PODMAN_GUARD_INSTALLATION_ID"] = GUARD_INSTALLATION_ID
    try:
        os.execve(
            compose_command[0],
            [*compose_command, *arguments],
            compose_environment,
        )
    except OSError:
        reject("failed to execute the Compose guard", category=ViolationCategory.INPUT)
