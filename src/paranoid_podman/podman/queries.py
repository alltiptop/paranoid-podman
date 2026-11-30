"""Argument policies for Podman reporting and explicit-target commands."""

import re
from dataclasses import dataclass

from paranoid_podman.common.build_inputs import is_safe_image_reference
from paranoid_podman.common.errors import ViolationCategory
from paranoid_podman.podman.errors import reject
from paranoid_podman.podman.validation import (
    CONTAINER_REFERENCE_PATTERN,
    validate_inspection_value,
)


@dataclass(frozen=True)
class CommandForm:
    flags: str = ""
    values: str = ""
    operands: str = "name"
    minimum: int = 0
    maximum: int | None = 0


FORMAT = "--format"
SHORT_FORMAT = "-f --format"
FILTER_FORMAT = "-f --filter --format"
LIST_FLAGS = "-q --quiet -n --noheading"
ONE = CommandForm(minimum=1, maximum=1)
IMAGE = CommandForm(operands="image", minimum=1, maximum=1)
INSPECT = CommandForm(values=SHORT_FORMAT, minimum=1, maximum=None)
REGISTRY_TRANSFER = CommandForm("-q --quiet", operands="image", minimum=1, maximum=1)

FORMS = {
    "version": CommandForm(values=SHORT_FORMAT),
    "ps": CommandForm(
        "-a --all -q --quiet -s --size -p --pod -l --latest --external --namespace --ns --noheading --no-trunc",
        FILTER_FORMAT + " -n --last --sort -w --watch",
    ),
    "logs": CommandForm(
        "-f --follow -t --timestamps -n --names --color --details -l --latest",
        "--since --tail --until",
        maximum=None,
    ),
    "completion": CommandForm("--no-desc", operands="shell", minimum=1, maximum=1),
    "login": CommandForm("--get-login", operands="image", maximum=1),
    "machine list": CommandForm(LIST_FLAGS, FORMAT),
    "machine info": CommandForm(values=SHORT_FORMAT),
    "machine inspect": CommandForm(values=FORMAT, maximum=None),
    "pull": REGISTRY_TRANSFER,
    "push": REGISTRY_TRANSFER,
    "artifact pull": REGISTRY_TRANSFER,
    "artifact push": REGISTRY_TRANSFER,
    "artifact ls": CommandForm(LIST_FLAGS + " --no-trunc", FORMAT),
    "artifact inspect": CommandForm(
        values=SHORT_FORMAT, operands="image", minimum=1, maximum=1
    ),
    "buildx inspect": CommandForm("--bootstrap"),
    "container exists": CommandForm("--external", minimum=1, maximum=1),
    "container diff": CommandForm(values=FORMAT, minimum=1, maximum=2),
    "diff": CommandForm(values=FORMAT, operands="object", minimum=1, maximum=2),
    "image diff": CommandForm(values=FORMAT, operands="image", minimum=1, maximum=2),
    "events": CommandForm("--stream --no-trunc", FILTER_FORMAT + " --since --until"),
    "stats": CommandForm(
        "-a --all -l --latest --no-stream --no-reset --no-trunc",
        "--format -i --interval",
        maximum=None,
    ),
    "port": CommandForm("-a --all -l --latest", operands="port", maximum=2),
    "wait": CommandForm(
        "--ignore --exit-first-match",
        "--condition -i --interval",
        minimum=1,
        maximum=None,
    ),
    "top": CommandForm(operands="top", minimum=1, maximum=None),
    "mount": CommandForm("--no-trunc", FORMAT),
    "image mount": CommandForm(values=FORMAT),
    "images": CommandForm(
        LIST_FLAGS + " -a --all --digests --history --no-trunc",
        FILTER_FORMAT + " --sort",
        "image",
        maximum=1,
    ),
    "history": CommandForm("-H --human -q --quiet --no-trunc", FORMAT, "image", 1, 1),
    "image exists": IMAGE,
    "image tree": CommandForm("--whatrequires", operands="image", minimum=1, maximum=1),
    "image trust show": CommandForm(
        "-j --json -n --noheading --raw", operands="image", maximum=1
    ),
    "search": CommandForm(
        "--compatible --list-tags --no-trunc", FILTER_FORMAT + " --limit", "image", 1, 1
    ),
    "manifest exists": IMAGE,
    "manifest inspect": IMAGE,
    "network ls": CommandForm(LIST_FLAGS + " --no-trunc", FILTER_FORMAT),
    "network exists": ONE,
    "network inspect": INSPECT,
    "volume ls": CommandForm(LIST_FLAGS, FILTER_FORMAT),
    "volume exists": ONE,
    "volume inspect": CommandForm("-a --all", SHORT_FORMAT, maximum=None),
    "volume prune": CommandForm("--dry-run -a --all", "--filter"),
    "pod ps": CommandForm(
        LIST_FLAGS
        + " --ctr-ids --ctr-names --ctr-status --no-trunc --namespace --ns -l --latest",
        FILTER_FORMAT + " --sort",
    ),
    "pod exists": ONE,
    "pod inspect": CommandForm("-l --latest", SHORT_FORMAT, maximum=None),
    "pod stats": CommandForm(
        "-a --all -l --latest --no-stream --no-reset", FORMAT, maximum=None
    ),
    "pod logs": CommandForm(
        "-f --follow -t --timestamps --color -n --names",
        "-c --container --since --tail --until",
        minimum=1,
        maximum=1,
    ),
    "pod top": CommandForm(operands="top", minimum=1, maximum=None),
    "secret ls": CommandForm(LIST_FLAGS, FILTER_FORMAT),
    "secret exists": ONE,
    "secret inspect": CommandForm("--pretty", SHORT_FORMAT, minimum=1, maximum=None),
    "farm list": CommandForm(LIST_FLAGS, FORMAT),
    "context inspect": CommandForm("-q --quiet", SHORT_FORMAT, maximum=None),
    "system connection list": CommandForm("-q --quiet", SHORT_FORMAT),
    "system df": CommandForm("-v --verbose", FORMAT),
    "system locks": CommandForm(),
    "system check": CommandForm("-q --quick", "-m --max"),
    "quadlet list": CommandForm("-n --noheading", FILTER_FORMAT),
    "generate spec": CommandForm("-c --compact -n --name", minimum=1, maximum=1),
    "generate systemd": CommandForm(
        "-n --name --new --no-header --template", minimum=1, maximum=1
    ),
    "kube generate": CommandForm(
        "-s --service --podman-only", "-t --type -r --replicas", minimum=1, maximum=None
    ),
    "save": CommandForm(
        "-q --quiet -m --multi-image-archive --uncompressed", FORMAT, "image", 1, None
    ),
    "rmi": CommandForm(
        "-i --ignore --no-prune", operands="image", minimum=1, maximum=None
    ),
    "untag": CommandForm(operands="image", minimum=2, maximum=None),
    "attach": CommandForm("--no-stdin --sig-proxy", minimum=1, maximum=1),
    "export": ONE,
    "healthcheck run": CommandForm("--ignore-result", minimum=1, maximum=1),
    "init": CommandForm(minimum=1, maximum=None),
    "kill": CommandForm(values="-s --signal", minimum=1, maximum=None),
    "pause": CommandForm(minimum=1, maximum=None),
    "rename": CommandForm(minimum=2, maximum=2),
    "restart": CommandForm(values="-t --time", minimum=1, maximum=None),
    "unpause": CommandForm(minimum=1, maximum=None),
}

# top can fall back to executing ps inside a container for non-native descriptors.
TOP_DESCRIPTORS = frozenset(
    "args capbnd capeff capinh capprm comm etime group groups hgroup hgroups hpid "
    "huser label nice pcpu pgid pid ppid rgroup ruser seccomp state time tty user vsz".split()
)

# Go templates can call exported methods. Machine inspect includes live VMFile
# objects, so only render their documented data fields.
MACHINE_INSPECT_FIELDS = frozenset(
    "Name State Rootful Rosetta Created LastUp UserModeNetworking ConfigDir.Path "
    "ConnectionInfo.PodmanSocket.Path ConnectionInfo.PodmanPipe.Path Resources.CPUs "
    "Resources.Memory Resources.DiskSize Resources.USBs SSHConfig.IdentityPath "
    "SSHConfig.Port SSHConfig.RemoteUsername".split()
)
TEMPLATE_FIELD = re.compile(r"{{\s*\.([A-Za-z0-9_.]+)\s*}}")


def validate_value(command: str, option: str, value: str) -> None:
    validate_inspection_value(value, "command option")
    if value.startswith("-") and value != "-1":
        reject("blocked option-shaped value", category=ViolationCategory.INPUT)
    if (
        command == "ps"
        and option in {"-n", "--last"}
        and (not re.fullmatch(r"[0-9]{1,5}", value) or int(value) > 10_000)
    ):
        reject("blocked invalid container-list limit", category=ViolationCategory.INPUT)
    if option == "--format":
        if command == "save" and value not in {"docker-archive", "oci-archive"}:
            reject("save requires an archive format", category=ViolationCategory.POLICY)
        if command == "machine inspect":
            fields = TEMPLATE_FIELD.findall(value)
            literal = TEMPLATE_FIELD.sub("", value)
            if (
                "{" in literal
                or "}" in literal
                or not MACHINE_INSPECT_FIELDS.issuperset(fields)
            ):
                reject(
                    "use machine inspect data fields or the default JSON output",
                    category=ViolationCategory.POLICY,
                )


def valid_operand(kind: str, value: str, index: int) -> bool:
    if kind == "shell":
        return value in {"bash", "zsh", "fish", "powershell"}
    if kind == "port" and (index == 1 or "/" in value):
        return (
            bool(re.fullmatch(r"[0-9]{1,5}(/(tcp|udp|sctp))?", value))
            and 0 < int(value.split("/")[0]) <= 65535
        )
    if kind == "top" and index:
        return all(item in TOP_DESCRIPTORS for item in value.split(","))
    if kind in {"image", "object"}:
        if is_safe_image_reference(value):
            return True
        if kind == "image":
            return False
    return bool(CONTAINER_REFERENCE_PATTERN.fullmatch(value))


def checked_operand_positions(command: str, arguments: list[str]) -> list[int]:
    form = FORMS[command]
    flags, values = form.flags.split(), form.values.split()
    operands: list[int] = []
    options = True
    enabled_flags: set[str] = set()
    iterator = enumerate(arguments)
    for position, argument in iterator:
        if options and argument == "--":
            if form.operands == "top" and operands:
                reject(
                    "top accepts native descriptors only",
                    category=ViolationCategory.POLICY,
                )
            options = False
            continue
        if not options or not argument.startswith("-"):
            if not valid_operand(form.operands, argument, len(operands)):
                reject("invalid command operand", category=ViolationCategory.INPUT)
            operands.append(position)
            continue
        option, separator, value = argument.partition("=")
        if len(option) > 2 and option[:2] in values and not option.startswith("--"):
            option, value, separator = argument[:2], argument[2:], "="
        if option in values:
            if not separator:
                _, value = next(iterator, (-1, ""))
            validate_value(command, option, value)
        elif option in flags:
            if separator and value not in {"true", "false"}:
                reject("invalid Boolean option", category=ViolationCategory.INPUT)
            if not separator or value == "true":
                enabled_flags.add(option)
            else:
                enabled_flags.discard(option)
        elif (
            not separator
            and re.fullmatch(r"-[a-zA-Z]{2,}", option)
            and all(f"-{letter}" in flags for letter in option[1:])
        ):
            enabled_flags.update(f"-{letter}" for letter in option[1:])
        else:
            reject(
                "blocked unreviewed Podman command option",
                category=ViolationCategory.UNSUPPORTED,
            )

    if command == "login" and "--get-login" not in enabled_flags:
        reject(
            "registry login requires host credential management",
            category=ViolationCategory.POLICY,
        )
    if command == "volume prune" and "--dry-run" not in enabled_flags:
        reject("volume prune requires --dry-run", category=ViolationCategory.POLICY)
    selectors = {
        "port": {"-a", "--all", "-l", "--latest"},
        "logs": {"-l", "--latest"},
        "pod inspect": {"-l", "--latest"},
        "volume inspect": {"-a", "--all"},
    }
    if (
        not operands
        and command in selectors
        and enabled_flags.isdisjoint(selectors[command])
    ):
        reject("missing object to inspect", category=ViolationCategory.INPUT)
    if len(operands) < form.minimum or (
        form.maximum is not None and len(operands) > form.maximum
    ):
        reject(
            "blocked unreviewed Podman command operands",
            category=ViolationCategory.UNSUPPORTED,
        )
    return operands
