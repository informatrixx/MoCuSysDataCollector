"""Privacy and evidence checks for the passive security inventory."""
from datetime import timedelta
import io
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from mocu_sysdata import apt_refresh, fleet_receiver, host_security, security_assessment, security_exports, surface_observer
from mocu_sysdata.contracts import decode, encode, now, timestamp, validate
from mocu_sysdata.fleet_contract import values_for
from mocu_sysdata.report_delivery import bundle_for, read_bundle
from mocu_sysdata.inventory_contract import ACTIVE_DOCKER_DISCOVERY
from mocu_sysdata.surface_contract import COMPONENT
from test_issue4_pilot import SOURCE_DIR, combined

AT = now()
INSTANT = timestamp(AT)
CANARY = "fixture-secret-synthetic"
DIGEST = "sha256:" + "a" * 64
RUNTIME_IMAGE = {"digest": DIGEST, "arch": "amd64", "alias": "container-public"}


def docker_evidence(status, count, aliases):
    return {"snapshot_version": 1, "observed_at": AT, "daemon_active": True,
            "discovery": ACTIVE_DOCKER_DISCOVERY, "coverage": {"status": status, "active_count": count},
            "containers": [{"alias": alias, "state": "populated_cgroup", "resource_status": "not_available",
                            "resources": values_for("docker_containers"), "mount_status": "not_available", "mounts": []}
                           for alias in aliases]}


def osv_projection(ecosystem, requested, *advisories):
    raw = io.BytesIO()
    with ZipFile(raw, "w") as archive:
        for index, row in enumerate(advisories):
            archive.writestr(f"{index}.json", encode(row))
    return security_assessment.project_osv(raw, ecosystem, requested)


class SecuritySurfaceTests(unittest.TestCase):
    def test_partial_public_sbom_retains_components_outside_supported_ecosystems(self):
        image = {"digest": DIGEST, "arch": "amd64", "components": [
            {"ecosystem": "Go", "name": "example.org/tool", "version": "v1.2.3"},
        ], "sbom_omitted": 207}
        report = {"software_builds": {"entries": [image]}, "running_images": {"entries": [RUNTIME_IMAGE]}}
        result, = security_assessment.image_findings(report, {"Go": {
            "scope": [["example.org/tool", "v1.2.3"]], "matches": [], "unresolved": [],
        }})
        self.assertEqual(result["sbom_status"], "partial")
        self.assertEqual(result["sbom_omitted"], 207)
        self.assertEqual(result["unresolved_components"], 207)

    def test_host_metadata_has_no_names_paths_addresses_or_raw_arguments(self):
        examples = ' '.join(('-A DOCKER -d 192.0.2.2/32 ! -i dock0 -p tcp -m tcp --dport 2259',
                             '-m comment --comment', CANARY, '-j DNAT --to-destination 172.16.0.2:3306'))
        nft = {"nftables": [{"chain": {"family": "ip", "table": "filter", "name": "INPUT",
                                      "hook": "input", "policy": "accept"}}]}
        firewall, nat, omitted = host_security.firewall_values(nft, {"ipv4": "*nat\n" + examples, "ipv6": ""})
        self.assertEqual(omitted, 0)
        self.assertEqual(nat, [{"family": "ipv4", "protocol": "tcp", "port": 2259, "target_port": 3306,
                                "source_selector": False, "destination_selector": True, "interface_selector": True}])
        observations = host_security.empty("partial")
        observations.update(observed_at=AT, firewall=firewall, nat=nat, nat_omitted=0, firewall_status="observed",
                            samba=host_security.samba_values(f"[{CANARY}]\npath = /tmp/{CANARY}\nguest ok = Yes\nread only = No"),
                            ssh=host_security.ssh_values(f"passwordauthentication yes\nallowusers {CANARY}\n"))
        raw = encode(observations)
        for value in (CANARY, "192.0.2.2", "172.16.0.2", "dock0"):
            self.assertNotIn(value.encode(), raw)
        report = combined(AT)
        report["host_security"] = observations
        operations, inventory = read_bundle(bundle_for(report))
        self.assertEqual(operations["host_security"], observations)
        self.assertNotIn("host_security", inventory)
        assessed = security_assessment.assess_host(operations, None, {"observed_at": None, "images": {}}, INSTANT, 86400)
        self.assertEqual({row["kind"] for row in assessed["configuration_findings"]},
                         {"samba_guest_writable_configured", "ssh_password_login_configured",
                          "local_input_policy_accept_without_rules"})
        with patch.object(host_security, "protected_file", return_value=raw):
            stale = host_security.read_observations(INSTANT + timedelta(hours=1), {}, [])
        self.assertEqual(stale["status"], "stale")
        self.assertEqual(security_assessment.configuration_findings(stale), [])

    def test_linux_tracker_uses_running_source_and_keeps_stale_observation_unknown(self):
        report = combined(AT)
        report["legacy"]["os"].update(id="debian", version_id="13")
        obs = host_security.empty("partial")
        obs.update(observed_at=AT, running_kernel_source="6.12.115-2", running_kernel_release="6.12.115-amd64")
        report["host_security"] = obs
        self.assertIn("linux", security_assessment.debian_tracker.scope_for([report])["trixie"])
        tracker = {"coverage": {"trixie": {"linux"}}, "rules": {
            ("trixie", "linux"): {"CVE-2026-1234": ("resolved", "6.12.118-1", "high")}}}
        result = security_assessment.running_kernel_fix(report, tracker)
        self.assertEqual(result["fix_version"], "6.12.118-1")
        self.assertEqual(result["status"], "fix_listed")
        with patch.object(host_security, "protected_file", return_value=encode(obs)):
            unbound = host_security.read_observations(INSTANT, {"running": None, "installed": []}, [])
        report["host_security"] = unbound
        self.assertEqual(security_assessment.running_kernel_fix(report, tracker)["status"], "unknown")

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
            RUNTIME_IMAGE,
            {"digest": "sha256:" + "b" * 64, "arch": "amd64", "alias": "container-private"},
        ]}
        docker = docker_evidence("complete", 2, [row["alias"] for row in live["entries"]])
        with patch.object(security_exports, "protected_file", side_effect=[encode([approved]), encode(live)]):
            assets, running = security_exports.read_builds(docker, INSTANT)
        self.assertEqual(running["omitted"], 1)
        self.assertEqual(assets["entries"], [approved])
        self.assertNotIn(b"b" * 64, encode(running))

        projection = osv_projection("PyPI", {("public-fixture", "1.0"), ("public-fixture", "2.0")},
            {"id": "TEST-2026-1234", "aliases": ["CVE-2026-1234"],
             "affected": [{"package": {"name": "public-fixture", "ecosystem": "PyPI"},
                           "versions": ["1.0"], "ranges": [{"type": "ECOSYSTEM"}]}]})
        self.assertEqual(len(projection["matches"]), 1)
        self.assertEqual(projection["unresolved"], [("public-fixture", "2.0")])

    def test_osv_identifiers_and_unknown_coverage_reach_image_findings(self):
        component = {"name": "public-fixture", "version": "1.2.3", "ecosystem": "npm"}
        approved = {"digest": DIGEST, "arch": "amd64", "components": [component]}
        report = {"software_builds": {"entries": [approved]}, "running_images": {"entries": [RUNTIME_IMAGE]}}
        requested = {(component["name"], component["version"])}
        for identifier, interpretable in (("GHSA-vp9c-fpxx-744v", True), ("TEST-2026-1234", True),
                                           ("BAD/ID", False), ("TEST-" + "x" * 100, False), (None, False)):
            with self.subTest(identifier=identifier):
                projection = osv_projection("npm", requested,
                    {"id": identifier, "affected": [{"package": {"name": component["name"], "ecosystem": "npm"},
                                                    "versions": [component["version"]]}]},
                    {"id": "BAD/UNRELATED", "affected": [{"package": {"name": "another-package", "ecosystem": "npm"}}]})
                row, = security_assessment.image_findings(report, {"npm": projection})
                self.assertEqual([finding["advisory"] for finding in row["findings"]],
                                 [identifier] if interpretable else [])
                self.assertEqual(row["unresolved_components"], int(not interpretable))

    def test_ecosystem_versions_round_trip_and_match_osv(self):
        components = [
            {"name": "example.org/tool", "version": "v1.2.3", "ecosystem": "Go"},
            {"name": "public-python", "version": "1!1.0", "ecosystem": "PyPI"},
            {"name": "@fixture/node", "version": "1.2.3", "ecosystem": "npm"},
            {"name": "public-crate", "version": "0.5.0-rc.1", "ecosystem": "crates.io"},
            {"name": "org.example:artifact", "version": "1.2.3.Final", "ecosystem": "Maven"},
            {"name": "public-deb", "version": "2:1.0-1~deb12u1", "ecosystem": "Debian"},
        ]
        approved = {"digest": DIGEST, "arch": "amd64", "components": components}
        live = {"schema_version": 1, "observed_at": AT, "entries": [RUNTIME_IMAGE]}
        docker = docker_evidence("complete", 1, [RUNTIME_IMAGE["alias"]])
        report = combined(AT)
        with patch.object(security_exports, "protected_file", side_effect=[encode([approved]), encode(live)]):
            report["software_builds"], report["running_images"] = security_exports.read_builds(docker, INSTANT)
        operations, snapshot = read_bundle(bundle_for(report))
        self.assertEqual(snapshot["software_builds"]["entries"], [approved])
        self.assertEqual(operations["running_images"]["entries"], [RUNTIME_IMAGE])
        sources = {}
        for component, osv_version in zip(components[:3], ("1.2.3", "1!1.0", "1.2.3")):
            ecosystem, name, version = (component[key] for key in ("ecosystem", "name", "version"))
            sources[ecosystem] = osv_projection(ecosystem, {(name, version)},
                {"id": "TEST-MATCH", "affected": [{"package": {"name": name, "ecosystem": ecosystem},
                                                  "versions": [osv_version]}]},
                {"id": "TEST-OTHER", "affected": [{"package": {"name": name, "ecosystem": ecosystem},
                                                  "versions": ["1.0", "1.2.3+incompatible"]}]})
        row, = security_assessment.image_findings(report, sources)
        self.assertEqual(row["findings"], [{**item, "advisory": "TEST-MATCH", "cves": ()} for item in components[:3]])
        self.assertEqual(row["unresolved_components"], 3)
        for ecosystem, version in (("Go", "v1.2"), ("Go", "v" + "1" * 125 + ".0.0"), ("npm", "1!1.0"),
                                   ("PyPI", "not a version"), ("PyPI", "1!"), ("Maven", "[1.0,2.0)"),
                                   ("crates.io", "1.2.*"), ("Debian", "1.2.3\n")):
            with self.subTest(ecosystem=ecosystem, version=version), self.assertRaises(ValueError):
                validate({"name": "public-fixture", "ecosystem": ecosystem, "version": version}, COMPONENT)

    def test_security_cli_reports_discovery_gaps_and_keeps_known_images(self):
        config = decode((SOURCE_DIR / "examples/fleet.receiver.json").read_bytes())
        config["hosts"]["pilot-01"].update(environment="sandbox", require_split=True)
        approved = {"digest": DIGEST, "arch": "amd64", "components": []}
        for status, total, aliases, evidence, omitted in (
            ("unsupported", None, [], "unavailable", None), ("error", None, [], "unavailable", None),
            ("limit", None, [], "unavailable", None), ("unverified_empty", None, [], "unavailable", None),
            ("limit", 3, [], "unavailable", 3), ("changed", 3, [RUNTIME_IMAGE["alias"]], "partial", 2),
            ("complete", 1, [RUNTIME_IMAGE["alias"]], "observed", 0),
        ):
            with self.subTest(status=status, total=total), TemporaryDirectory() as directory:
                root = Path(directory)
                state = root / "state"
                config_path = root / "receiver.json"
                config_path.touch(mode=0o600)
                config_path.write_bytes(encode(config))
                report = combined(AT)
                docker = docker_evidence(status, total, aliases)
                report["inventory"]["docker"].update(status="partial", snapshot=docker)
                live = {"schema_version": 1, "observed_at": AT, "entries": [RUNTIME_IMAGE]}
                with patch.object(security_exports, "protected_file", side_effect=[encode([approved]), encode(live)]):
                    report["software_builds"], report["running_images"] = security_exports.read_builds(docker, INSTANT)
                self.assertEqual(report["software_builds"]["status"], evidence)
                self.assertEqual(report["software_builds"]["omitted"], omitted)
                operations, snapshot = read_bundle(bundle_for(report))
                with fleet_receiver.database(state) as db:
                    fleet_receiver.store(db, snapshot, fleet_receiver.config_for(config), INSTANT)
                    fleet_receiver.store(db, operations, fleet_receiver.config_for(config), INSTANT)
                raw = subprocess.check_output([sys.executable, "-B", "-m", "mocu_sysdata.fleet_receiver",
                    "--config", str(config_path), "--state", str(state), "security", "--host", "pilot-01"], cwd=SOURCE_DIR)
                host, = decode(raw)["hosts"]
                self.assertEqual(host["image_evidence"], evidence)
                self.assertEqual(host["image_omitted"], omitted)
                self.assertEqual(host["image_discovery"], {"mode": ACTIVE_DOCKER_DISCOVERY, "status": status,
                    "active_count": total, "observed_count": len(aliases)})
                self.assertEqual([row["alias"] for row in host["images"]], aliases)

    def test_missing_image_catalog_preserves_discovery(self):
        docker = docker_evidence("changed", 3, [RUNTIME_IMAGE["alias"]])
        with patch.object(security_exports, "protected_file", side_effect=FileNotFoundError):
            builds, images = security_exports.read_builds(docker, INSTANT)
        self.assertEqual(builds["entries"], [])
        self.assertEqual(images["status"], "unavailable")
        self.assertEqual(images["omitted"], 3)
        self.assertEqual(images["discovery"]["status"], "changed")

    def test_legacy_image_evidence_cannot_imply_complete_discovery(self):
        report = combined(AT)
        report["running_images"] = {"status": "observed", "omitted": 0, "observed_at": AT, "entries": []}
        assessed = security_assessment.assess_host(
            report, None, {"observed_at": None, "images": {}}, INSTANT, 86400
        )
        self.assertEqual(assessed["image_evidence"], "unavailable")
        self.assertIsNone(assessed["image_omitted"])

    def test_old_osv_projections_require_refresh(self):
        old = {"observed_at": AT, "kev": [], "images": {"npm": {"scope": [["public-fixture", "1.2.3"]],
                                                                 "unresolved": [], "matches": []}}}
        with patch.object(security_assessment, "protected_file", return_value=encode(old)):
            self.assertEqual(security_assessment.load_public("/unused", INSTANT)["images"], {})
        current = {"schema_version": security_assessment.PROJECTION_VERSION, **old}
        with patch.object(security_assessment, "protected_file", return_value=encode(current)):
            self.assertEqual(security_assessment.load_public("/unused", INSTANT), current)
