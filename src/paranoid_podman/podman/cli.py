"""Podman command routing and policy errors to exit status."""

import sys
from typing import NoReturn

from paranoid_podman.common.diagnostics import print_violation
from paranoid_podman.common.errors import ViolationCategory
from paranoid_podman.podman.arguments import printable_option
from paranoid_podman.podman.build import build_command
from paranoid_podman.podman.catalog import (
    ADMIN_EFFECTS,
    ALIASES,
    GROUP_PATHS,
    command_path,
    help_topic,
)
from paranoid_podman.podman.commands import (
    build_info_command,
    build_inspect_command,
    build_remove_command,
    build_stop_command,
    build_tag_command,
)
from paranoid_podman.podman.errors import PolicyViolation, reject
from paranoid_podman.podman.execution import (
    debug_exec,
    execute_compose,
    execute_copy,
    execute_exec,
    execute_start,
    require_current_policy_container,
)
from paranoid_podman.podman.queries import FORMS, checked_operand_positions
from paranoid_podman.podman.runtime import build_run_create_command
from paranoid_podman.podman.settings import REAL_PODMAN, validate_configuration


def dispatch(argv: list[str]) -> NoReturn:
    validate_configuration()
    if not argv or argv in (
        ["help"],
        ["version"],
        ["-h"],
        ["--help"],
        ["-v"],
        ["--version"],
    ):
        debug_exec([REAL_PODMAN, *argv])

    topic = help_topic(argv)
    if topic is not None:
        debug_exec([REAL_PODMAN, "help", *topic])

    path = command_path(argv)
    spelling = " ".join(path)
    arguments = argv[len(path) :]
    command = ALIASES.get(spelling, spelling)
    if command in FORMS:
        operands = checked_operand_positions(command, arguments)
        if command in {
            "attach",
            "export",
            "healthcheck run",
            "init",
            "kill",
            "pause",
            "rename",
            "restart",
            "unpause",
        }:
            targets = operands[:1] if command == "rename" else operands
            for position in targets:
                arguments[position] = require_current_policy_container(
                    arguments[position], resolve_id=True
                )
        debug_exec([REAL_PODMAN, *path, *arguments])

    if command != spelling:
        argv = [*command.split(), *arguments]

    if argv[0] in {"run", "create"}:
        debug_exec(build_run_create_command(argv, 0))

    if len(argv) >= 2 and argv[0] == "container" and argv[1] in {"run", "create"}:
        debug_exec(build_run_create_command(argv, 1))

    if argv[0] == "inspect":
        debug_exec(build_inspect_command(argv, 0))

    if len(argv) >= 2 and argv[0] == "container" and argv[1] == "inspect":
        debug_exec(build_inspect_command(argv, 1, "container"))

    if len(argv) >= 2 and argv[0] == "image" and argv[1] == "inspect":
        debug_exec(build_inspect_command(argv, 1, "image"))

    if argv[0] == "info":
        debug_exec(build_info_command(argv))

    if argv[0] == "start":
        execute_start(argv, 0)

    if len(argv) >= 2 and argv[0] == "container" and argv[1] == "start":
        execute_start(argv, 1)

    if argv[0] == "stop":
        debug_exec(build_stop_command(argv, 0))

    if len(argv) >= 2 and argv[0] == "container" and argv[1] == "stop":
        debug_exec(build_stop_command(argv, 1))

    if argv[0] == "exec":
        execute_exec(argv, 0)

    if len(argv) >= 2 and argv[0] == "container" and argv[1] == "exec":
        execute_exec(argv, 1)

    if argv[0] == "tag":
        debug_exec(build_tag_command(argv))

    if argv[0] == "rm":
        debug_exec(build_remove_command(argv, 0))

    if len(argv) >= 2 and argv[0] == "container" and argv[1] == "rm":
        debug_exec(build_remove_command(argv, 1))

    if argv[0] == "cp":
        execute_copy(argv)

    if argv[0] == "build":
        debug_exec(build_command(argv, 0))

    if argv == ["buildx", "version"]:
        debug_exec([REAL_PODMAN, *argv])

    if len(argv) >= 2 and argv[0] == "buildx" and argv[1] == "build":
        debug_exec(build_command(argv, 1))

    if argv[0] == "compose":
        execute_compose(argv[1:])

    if argv[0].startswith("-"):
        reject(
            f"blocked global option {printable_option(argv[0])}; "
            "guarded commands do not accept Podman global overrides",
            category=ViolationCategory.POLICY,
        )
    if path and path not in GROUP_PATHS and path[0] in ADMIN_EFFECTS:
        reject(
            f"blocked host administration: {ADMIN_EFFECTS[path[0]]}",
            category=ViolationCategory.POLICY,
        )
    reject(
        "blocked unreviewed Podman command; use the real Podman binary "
        "deliberately for host administration",
        category=ViolationCategory.UNSUPPORTED,
    )


def main() -> int:
    try:
        dispatch(sys.argv[1:])
    except PolicyViolation as error:
        print_violation("podman-guard", error)
        return 125
    return 0
