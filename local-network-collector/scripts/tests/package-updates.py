#!/usr/bin/env python3
"""Static safety checks for the Collector signed-package updater."""

import pathlib
import subprocess
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
PACKAGING = ROOT / "packaging"


class CollectorPackageUpdateTests(unittest.TestCase):
    def test_updater_is_opt_in_and_uses_fixed_signed_repositories(self):
        updater = (PACKAGING / "sadapp-local-network-collector-updater.sh").read_text()
        environment = (PACKAGING / "sadapp-local-network-collector.env").read_text()
        self.assertIn("REMOTE_UPDATES_ENABLED=false", environment)
        source = (ROOT / "src/main.rs").read_text()
        cli = (ROOT / "src/config_cli.rs").read_text()
        self.assertIn("config_cli::run", source)
        self.assertIn("sadapp-local-network-collector help", cli)
        self.assertIn("config validate", cli)
        self.assertIn("enabled_setting=", updater)
        self.assertIn("PACKAGE=sadapp-local-network-collector", updater)
        self.assertIn("DEB_URL=https://deb.sadapp.org", updater)
        self.assertIn("RPM_URL=https://rpm.sadapp.org", updater)
        self.assertIn("D1B7FC190D023F05C27C8AF3267463E5D478CA78", updater)
        self.assertIn("packageSha256", updater)
        self.assertIn("sha256sum", updater)
        self.assertIn("--disablerepo='*'", updater)
        self.assertIn("Dir::Etc::sourcelist=", updater)
        self.assertIn("--no-download install", updater)
        self.assertNotIn("eval ", updater)
        self.assertNotIn("curl ", updater)
        self.assertNotIn("sh -c", updater)
        subprocess.run(["sh", "-n", str(PACKAGING / "sadapp-local-network-collector-updater.sh")], check=True)

    def test_package_installs_the_updater_service_and_timer(self):
        nfpm = (PACKAGING / "nfpm.yaml").read_text()
        self.assertIn("sadapp-local-network-collector-updater.service", nfpm)
        self.assertIn("sadapp-local-network-collector-updater.timer", nfpm)
        self.assertIn("/usr/libexec/sadapp-local-network-collector-updater", nfpm)


if __name__ == "__main__":
    unittest.main()
