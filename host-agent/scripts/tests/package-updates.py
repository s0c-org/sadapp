#!/usr/bin/env python3
"""Focused static and request-validation tests for the Host Agent updater package."""

import json
import pathlib
import shutil
import subprocess
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
PACKAGING = ROOT / "packaging"
UPDATER = PACKAGING / "sadapp-host-agent-updater.sh"
SCRATCH = ROOT / "target" / "host-agent-package-update-tests"


class HostAgentPackageUpdateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        SCRATCH.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(SCRATCH, ignore_errors=True)

    def validate(self, payload):
        path = SCRATCH / f"{len(payload)}-{hash(payload)}.json"
        path.write_bytes(payload)
        result = subprocess.run(
            [str(UPDATER), "--validate-request-file", str(path)],
            text=True,
            capture_output=True,
        )
        path.unlink(missing_ok=True)
        return result

    def test_accepts_exact_version_request(self):
        payload = (
            b'{"schemaVersion":1,"requestId":"request-1",'
            b'"targetVersion":"0.2.23-1","channel":"stable",'
            b'"packageSha256":"'
            b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'
        )
        result = self.validate(payload)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.splitlines(),
            [
                "request-1",
                "0.2.23-1",
                "stable",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ],
        )

    def test_rejects_execution_fields_and_noncanonical_requests(self):
        requests = [
            {
                "schemaVersion": 1,
                "requestId": "request-1",
                "targetVersion": "0.2.23-1",
                "channel": "stable",
                "packageSha256": "a" * 64,
                "url": "https://example.invalid/package.deb",
            },
            {
                "schemaVersion": 1,
                "requestId": "request-1",
                "targetVersion": "0.2.23-1; touch owned",
                "channel": "stable",
                "packageSha256": "a" * 64,
            },
            {
                "schemaVersion": 1,
                "requestId": "request-1",
                "targetVersion": "0.2.23-1",
                "channel": "stable",
                "packageSha256": "A" * 64,
            },
        ]
        for request in requests:
            with self.subTest(request=request):
                result = self.validate(json.dumps(request, separators=(",", ":")).encode())
                self.assertNotEqual(result.returncode, 0)
        self.assertNotEqual(
            self.validate(
                b'{"channel":"stable","requestId":"request-1",'
                b'"schemaVersion":1,"targetVersion":"0.2.23-1",'
                b'"packageSha256":"'
                b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'
            ).returncode,
            0,
        )

    def test_package_contains_opt_in_updater_service_and_timer(self):
        nfpm = (PACKAGING / "nfpm.yaml").read_text()
        environment = (PACKAGING / "sadapp-host-agent.env").read_text()
        postinstall = (PACKAGING / "postinstall.sh").read_text()
        self.assertIn("sadapp-host-agent-updater.service", nfpm)
        self.assertIn("sadapp-host-agent-updater.timer", nfpm)
        self.assertIn("/usr/libexec/sadapp-host-agent-updater", nfpm)
        self.assertIn("API_REMOTE_UPDATES_ENABLED=false", environment)
        source = (ROOT / "src/main.rs").read_text()
        cli = (ROOT / "src/linux_config.rs").read_text()
        self.assertIn("linux_config::run", source)
        self.assertIn("sadapp-host-agent help", cli)
        self.assertIn("config validate", cli)
        self.assertIn("enable --now sadapp-host-agent-updater.timer", postinstall)

    def test_updater_has_fixed_package_trust_and_no_shell_execution(self):
        script = UPDATER.read_text()
        self.assertIn("PACKAGE=sadapp-host-agent", script)
        self.assertIn("DEB_URL=https://deb.sadapp.org", script)
        self.assertIn("RPM_URL=https://rpm.sadapp.org", script)
        self.assertIn("D1B7FC190D023F05C27C8AF3267463E5D478CA78", script)
        self.assertIn('"Dir::Etc::sourceparts=-"', script)
        self.assertIn('isolated_source="$DOWNLOAD_DIR/sadapp.list"', script)
        self.assertIn('isolated_repo="$DOWNLOAD_DIR/repos/sadapp.repo"', script)
        self.assertIn('apt-get "${apt_options[@]}" download', script)
        self.assertIn("--disablerepo='*'", script)
        self.assertIn('rpm -qp --qf', script)
        self.assertIn('sha256sum "$artifact"', script)
        self.assertIn('"$package_sha256"', script)
        self.assertNotIn('upgrade -y -- "$PACKAGE', script)
        self.assertNotIn('install --only-upgrade -y -- "$PACKAGE=', script)
        self.assertNotIn("eval ", script)
        self.assertNotIn("bash -c", script)
        self.assertNotIn("sh -c", script)

        subprocess.run(["bash", "-n", str(UPDATER)], check=True)
if __name__ == "__main__":
    unittest.main()
