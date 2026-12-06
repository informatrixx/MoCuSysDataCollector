"""Privacy and evidence checks for the passive security inventory."""
from datetime import timedelta
import io
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from mocu_sysdata import apt_refresh, security_assessment, security_exports, surface_observer
from mocu_sysdata.contracts import encode, now, timestamp
from mocu_sysdata.report_delivery import bundle_for, read_bundle
from mocu_sysdata.inventory_contract import ACTIVE_DOCKER_DISCOVERY
from test_issue4_pilot import combined

AT = now()
INSTANT = timestamp(AT)
CANARY = "fixture-secret-synthetic"
DIGEST = "sha256:" + "a" * 64


class SecuritySurfaceTests(unittest.TestCase):
    def test_kernel_socket_diagnostics_hide_unix_names(self):
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp, socket.socket(
            socket.AF_UNIX
        ) as unix, TemporaryDirectory() as directory:
            tcp.bind(("127.0.0.1", 0))
            tcp.listen()
            udp.bind(("0.0.0.0", 0))
            unix.bind(str(Path(directory) / CANARY))
            unix.listen()
            tcp_port, udp_port = tcp.getsockname()[1], udp.getsockname()[1]
            observed = surface_observer.observe()
        bindings = {(row["protocol"], row["port"], row["binding"]) for row in observed["listeners"]}
        self.assertIn(("tcp", tcp_port, "loopback"), bindings)
        self.assertIn(("udp", udp_port, "wildcard"), bindings)
        self.assertGreater(observed["observed_count"], 0)
        self.assertNotIn(CANARY.encode(), encode(observed))
        self.assertNotIn(b"127.0.0.1", encode(observed))

    def test_private_package_projection_and_receiver_keep_unknown_runtime(self):
        report = combined(AT)
        package = report["inventory"]["packages"]["entries"][0]
        owners = [
            {"alias": "service-first", "container": None, "executable": "replaced",
             "package": package["package"], "arch": None},
            {"alias": "service-other", "container": None, "executable": "current_file",
             "package": CANARY, "arch": "amd64"},
        ]
        export = {"observed_at": AT, "status": "complete", "ownership_status": "complete",
                  "observed_count": 1, "scope": "host_network_namespace", "ipv4_forwarding": True,
                  "ipv6_forwarding": False, "listeners": [{"alias": "socket-test", "protocol": "tcp",
                      "family": "ipv4", "port": 443, "binding": "wildcard", "ownership": "ambiguous", "owners": owners}]}
        with patch.object(surface_observer, "protected_file", return_value=encode(export)):
            report["surface"] = surface_observer.read_surface([package], INSTANT)
        self.assertNotIn(CANARY.encode(), encode(report))
        self.assertIsNone(report["surface"]["listeners"][0]["owners"][1]["package"])
        _, snapshot = read_bundle(bundle_for(report))
        self.assertNotIn("surface", snapshot)
        assessed = security_assessment.assess_host(report, None, {"observed_at": None, "kev": None, "images": {}},
                                                  INSTANT, 86400)
        listener = assessed["surface"]["listeners"][0]
        self.assertEqual(listener["owners"][0]["affected_runtime"], "unknown")
        self.assertEqual(listener["external_reachability"], "unknown")
        self.assertEqual(security_assessment.assess_host(report, None, {}, INSTANT + timedelta(days=2), 86400),
                         {"report_status": "stale", "collected_at": AT, "report_id": report["report_id"]})

    def test_confirmed_apt_failure_never_creates_refresh_marker(self):
        with TemporaryDirectory() as directory:
            target = Path(directory) / "updated.json"
            with patch.object(apt_refresh.subprocess, "run", side_effect=apt_refresh.subprocess.CalledProcessError(100, "apt")):
                with self.assertRaises(apt_refresh.subprocess.CalledProcessError):
                    apt_refresh.refresh(["trixie"], target)
            self.assertFalse(target.exists())
            with patch.object(apt_refresh.subprocess, "run") as apt:
                apt_refresh.refresh(["trixie"], target)
            self.assertIn("--error-on=any", apt.call_args.args[0])
            self.assertTrue(target.is_file())

    def test_only_approved_public_builds_and_versions_match_exactly(self):
        approved = {"digest": DIGEST, "arch": "amd64",
                    "components": [{"name": "public-fixture", "version": "1.0", "ecosystem": "PyPI"}]}
        live = {"schema_version": 1, "observed_at": AT, "entries": [
            {"digest": DIGEST, "arch": "amd64", "alias": "container-public"},
            {"digest": "sha256:" + "b" * 64, "arch": "amd64", "alias": "container-private"},
        ]}
        docker = {"observed_at": AT, "discovery": ACTIVE_DOCKER_DISCOVERY, "containers": [
            {"alias": row["alias"], "state": "populated_cgroup"} for row in live["entries"]]}
        with patch.object(security_exports, "protected_file", side_effect=[encode([approved]), encode(live)]):
            assets, running = security_exports.read_builds(docker, INSTANT)
        self.assertEqual(running["omitted"], 1)
        self.assertEqual(assets["entries"], [approved])
        self.assertNotIn(b"b" * 64, encode(running))

        raw = io.BytesIO()
        with ZipFile(raw, "w") as archive:
            archive.writestr("a.json", encode({"id": "TEST-2026-1234", "aliases": ["CVE-2026-1234"],
                "affected": [{"package": {"name": "public-fixture", "ecosystem": "PyPI"},
                              "versions": ["1.0"], "ranges": [{"type": "ECOSYSTEM"}]}]}))
        projection = security_assessment.project_osv(raw, "PyPI", {("public-fixture", "1.0"), ("public-fixture", "2.0")})
        self.assertEqual(len(projection["matches"]), 1)
        self.assertEqual(projection["unresolved"], [("public-fixture", "2.0")])
