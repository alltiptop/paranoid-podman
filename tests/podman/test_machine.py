"""Guard decisions specific to the remote Machine engine."""

import json
import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from paranoid_podman.common.provenance import expected_provenance_output
from paranoid_podman.podman import cli, execution
from paranoid_podman.podman.errors import PolicyViolation

TUN = ["--device=/dev/net/tun", "--cap-add=NET_ADMIN"]
IMAGE = "localhost/test-vpn"


class MachineTests(unittest.TestCase):
    def test_machine_tun_is_confined_to_the_runtime_arguments(self):
        with patch.object(cli, "execute_machine") as execute:
            cli.dispatch_machine(
                "dev", ["container", "create", *TUN, IMAGE, "--network=host"]
            )
        name, cmd, targets = execute.call_args.args
        self.assertEqual((name, targets), ("dev", ()))
        self.assertEqual(cmd[-2:], [IMAGE, "--network=host"])
        for arg in (
            *TUN,
            "--cap-drop=ALL",
            "--network=pasta",
            "--security-opt=no-new-privileges",
        ):
            self.assertIn(arg, cmd[:-2])

    def test_machine_rejects_unsafe_requests_before_contacting_provider(self):
        options = (
            ["--device=/dev/kvm", TUN[1]],
            TUN[:1],
            TUN[1:],
            [*TUN, "--net=host"],
            [*TUN, "--net=container:other"],
            [*TUN, "--net=bridge", "--net=pasta"],
            [*TUN, "--privileged"],
            ["--cap-add=SYS_ADMIN", TUN[0]],
            ["-v", "/etc:/guest"],
            ["--mount", "type=bind,src=/etc,dst=/guest"],
            ["--mount", "type=volume,src=another-project,dst=/guest"],
        )
        with patch.object(cli, "execute_machine") as execute:
            for flags in options:
                with self.subTest(flags=flags), self.assertRaises(PolicyViolation):
                    cli.dispatch_machine("dev", ["run", *flags, IMAGE])
            execute.assert_not_called()
        with self.assertRaises(PolicyViolation):
            cli.dispatch(["run", *TUN, IMAGE])

    def test_mismatched_inspect_never_opens_socket(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "podman").mkdir()
            expected = root / "podman/dev-api.sock"
            record = {
                "Name": "dev",
                "State": "running",
                "Rootful": False,
                "ConnectionInfo": {"PodmanSocket": {"Path": str(expected)}},
            }
            for changes in (
                {"Name": "other"},
                {"Rootful": True},
                {"State": "stopped"},
                {
                    "ConnectionInfo": {
                        "PodmanSocket": {"Path": "/run/podman/podman.sock"}
                    }
                },
            ):
                with (
                    self.subTest(changes=changes),
                    patch.object(execution.subprocess, "run") as probe,
                    patch.object(execution.os, "open") as open_fd,
                ):
                    probe.return_value.stdout = json.dumps([record | changes])
                    with self.assertRaises(PolicyViolation):
                        execution.open_machine_socket("dev", root)
                    open_fd.assert_not_called()

    def test_machine_queries_and_action_use_one_pinned_endpoint(self):
        first, second = socket.socketpair()
        with (
            first,
            second,
            patch.object(
                execution,
                "open_machine_socket",
                side_effect=lambda *_: os.dup(first.fileno()),
            ),
            patch.object(execution.subprocess, "run") as probe,
            patch.object(execution, "debug_exec") as final,
        ):
            ident = "f" * 64
            probe.side_effect = [
                subprocess.CompletedProcess([], 0, b"true\n"),
                subprocess.CompletedProcess(
                    [], 0, f"{ident}\t{expected_provenance_output()}\n"
                ),
            ]
            cli.dispatch_machine(
                "dev", ["container", "exec", "--env", "X=vpn", "vpn", "echo", "vpn"]
            )
            command = final.call_args.args[0]
            self.assertEqual(command[-3:], [ident, "echo", "vpn"])
            for call in probe.call_args_list:
                (fd,) = call.kwargs["pass_fds"]
                self.assertEqual(call.args[0][:3], command[:3])
                self.assertEqual(
                    command[1:3], ["--remote", f"--url=unix:///proc/self/fd/{fd}"]
                )
            probe.side_effect = [subprocess.CompletedProcess([], 0, b"false\n")]
            final.reset_mock()
            with self.assertRaises(PolicyViolation):
                cli.dispatch_machine("dev", ["run", *TUN, IMAGE])
            final.assert_not_called()


@unittest.skipUnless(
    os.environ.get("PARANOID_PODMAN_TEST_MACHINE")
    and os.environ.get("PARANOID_PODMAN_TEST_IMAGE"),
    "requires an explicitly selected running Machine and preloaded iproute2 image",
)
class LiveMachineTests(unittest.TestCase):
    def test_vpn_route_is_private_to_the_container(self):
        machine = os.environ["PARANOID_PODMAN_TEST_MACHINE"]
        image = os.environ["PARANOID_PODMAN_TEST_IMAGE"]
        guard = [
            str(Path(__file__).resolve().parents[2] / "bin/podman"),
            "--machine",
            machine,
        ]
        guest = ["/usr/bin/podman", "machine", "ssh", machine]
        route = ["ip", "-4", "route", "show", "192.0.2.123/32"]

        def run(*args):
            return subprocess.run(
                args, check=True, timeout=45, capture_output=True, text=True
            ).stdout.strip()

        def start(*flags):
            container = run(
                *guard, "run", "-d", "--rm", *flags, "--entrypoint=sleep", image, "300"
            )
            self.addCleanup(run, *guard, "stop", container)
            return [*guard, "exec", container]

        sibling = start()
        others = ([], guest, sibling)
        before = [run(*target, *route) for target in others]
        vpn = start(*TUN)
        run(*vpn, "ip", "tuntap", "add", "dev", "pp-tun0", "mode", "tun")
        run(*vpn, "ip", "link", "set", "pp-tun0", "up")
        run(*vpn, "ip", "route", "add", "192.0.2.123/32", "dev", "pp-tun0")
        self.assertIn("dev pp-tun0", run(*vpn, *route))
        self.assertEqual(before, [run(*target, *route) for target in others])
