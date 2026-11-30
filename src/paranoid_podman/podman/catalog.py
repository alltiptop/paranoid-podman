"""Reviewed Linux Podman command paths, including help-only administration topics."""

import re

# Keep command discovery independent of the provider at runtime. An upgrade must
# never make a new operation executable simply because it appears in --help.
COMMAND_GROUPS = {
    "": (
        "artifact attach auto-update build builder buildx commit completion compose "
        "container context cp create diff events exec export farm generate healthcheck "
        "help history image images import info init inspect kill kube load login logout "
        "logs machine manifest mount network pause play pod port ps pull push quadlet "
        "rename restart rm rmi run save search secret start stats stop system tag top "
        "umount unmount unpause unshare untag update version volume wait"
    ),
    "artifact": "add extract inspect list ls pull push remove rm",
    "buildx": "build inspect prune version",
    "container": (
        "attach checkpoint cleanup clone commit cp create diff exec exists export init "
        "inspect kill list logs ls mount pause port prune ps rename restart restore rm "
        "run runlabel start stats stop top umount unmount unpause update wait"
    ),
    "context": "create inspect list ls remove rm use",
    "farm": "build create list ls remove rm update",
    "generate": "kube spec systemd",
    "healthcheck": "run",
    "image": (
        "build diff exists history import inspect list load ls mount prune pull push rm "
        "save scp search sign tag tree trust umount unmount untag"
    ),
    "image trust": "set show",
    "kube": "apply down generate play",
    "machine": "cp info init inspect list ls os reset restart rm set ssh start stop",
    "machine os": "apply upgrade",
    "manifest": "add annotate create exists inspect push remove rm",
    "network": "connect create disconnect exists inspect list ls prune reload remove rm update",
    "play": "kube",
    "pod": "clone create exists inspect kill list logs ls pause prune ps restart rm start stats stop top unpause",
    "quadlet": "cat install list ls print rm",
    "secret": "create exists inspect list ls rm",
    "system": "check connection df dial-stdio events info locks migrate prune renumber reset service",
    "system connection": "add default list ls mv remove rename rm",
    "volume": "create exists export import inspect list ls mount prune reload remove rename rm unmount",
}
COMMAND_GROUPS["builder"] = COMMAND_GROUPS["buildx"]
GROUP_PATHS = {tuple(group.split()) for group in COMMAND_GROUPS if group}
COMMAND_PATHS = {
    (*group.split(), command)
    for group, children in COMMAND_GROUPS.items()
    for command in children.split()
}


def help_topic(argv: list[str]) -> tuple[str, ...] | None:
    if argv[0] == "compose":
        return None  # Compose help belongs to the guarded frontend.
    if argv[0] == "help":
        topic = tuple(argv[1:])
        # Cobra resolves these as help topics, including on newer providers.
        # Options must never reach the provider through this route.
        return (
            topic
            if all(re.fullmatch(r"[a-z][a-z0-9-]*", word) for word in topic)
            else None
        )
    if argv[-1] in {"--help", "-h"}:
        topic = tuple(argv[:-1])
    elif tuple(argv) in GROUP_PATHS:
        topic = tuple(argv)
    else:
        return None
    return topic if topic in COMMAND_PATHS else None


# Reuse the original argument validators for alternate spellings. Match only
# complete command paths, never arguments following an image or container name.
ALIASES = {
    "artifact list": "artifact ls",
    "builder build": "buildx build",
    "builder inspect": "buildx inspect",
    "builder version": "buildx version",
    "container cp": "cp",
    "container list": "ps",
    "container ps": "ps",
    "container ls": "ps",
    "container logs": "logs",
    "context list": "system connection list",
    "context ls": "system connection list",
    "farm ls": "farm list",
    "generate kube": "kube generate",
    "image build": "build",
    "image history": "history",
    "image list": "images",
    "image ls": "images",
    "image pull": "pull",
    "image push": "push",
    "image rm": "rmi",
    "image save": "save",
    "image search": "search",
    "image tag": "tag",
    "image untag": "untag",
    "machine ls": "machine list",
    "network list": "network ls",
    "pod list": "pod ps",
    "pod ls": "pod ps",
    "quadlet cat": "quadlet print",
    "quadlet ls": "quadlet list",
    "secret list": "secret ls",
    "system connection ls": "system connection list",
    "system events": "events",
    "system info": "info",
    "volume list": "volume ls",
}
for command in (
    "attach export init kill mount pause port rename restart stats top unpause wait"
).split():
    ALIASES[f"container {command}"] = command


def command_path(argv: list[str]) -> tuple[str, ...]:
    for length in (3, 2, 1):
        path = tuple(argv[:length])
        if path in COMMAND_PATHS:
            return path
    return ()


# These effects explain why a known operation has no executable form. Unknown
# children of a group still take the ordinary unsupported-command path.
ADMIN_EFFECTS = {
    "artifact": "imports, exports, publishes, or removes artifact data",
    "auto-update": "consults registry credentials and manages host services",
    "buildx": "prunes shared build storage",
    "builder": "prunes shared build storage",
    "commit": "captures a container filesystem as a reusable image",
    "container": "changes mounts, stored container state, or execution configuration",
    "context": "changes provider connections",
    "farm": "changes remote builders or delegates a build",
    "image": "changes shared storage, host files, or signing policy",
    "import": "imports filesystem data into shared image storage",
    "kube": "applies workloads outside the guarded creation path",
    "load": "imports an archive into shared image storage",
    "login": "accesses registry credentials",
    "logout": "changes registry credentials",
    "machine": "administers a host VM, its guest, or its data",
    "manifest": "changes or publishes a shared manifest",
    "network": "changes network configuration or attachments",
    "play": "applies workloads outside the guarded creation path",
    "pod": "changes a pod and its member containers without individual provenance",
    "quadlet": "reads or changes host service files",
    "secret": "reads or changes stored secret material",
    "system": "changes provider state, connections, or API access",
    "umount": "changes host mount state",
    "unmount": "changes host mount state",
    "unshare": "executes a host command in a user namespace",
    "update": "changes a container configuration after validation",
    "volume": "changes shared volume state or transfers volume contents",
}
