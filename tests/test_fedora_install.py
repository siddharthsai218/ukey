"""Exercise the launchers, startup configuration and health checks without touching a login session."""
import argparse
import contextlib
import io
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "daemon"))
import ukey_config
import ukey_daemon


class DesktopInstallTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.bin = self.directory / "bin"
        self.config = self.directory / "config.json"
        environment = patch.dict(os.environ, {
            "UKEY_CONFIG": str(self.config),
            "UKEY_BIN_DIR": str(self.bin),
            "UKEY_PAIRING_PATH": str(self.directory / "pairing.json"),
            "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
        })
        environment.start()
        self.addCleanup(environment.stop)

    def install_cli(self, check=True):
        return subprocess.run([str(ROOT / "install.sh"), "--cli-only"], check=check,
                              capture_output=True, text=True)

    def test_both_commands_after_fresh_install_and_upgrade(self):
        self.install_cli()
        for name in ("ukey", "ukeyctl"):
            self.assertIn("status", subprocess.check_output([name, "--help"], text=True))
        self.assertFalse(self.config.exists())
        ukey_config.save_config({"enabled": False, "auto_lock": True, "port": 18443})
        original = self.config.read_bytes()
        self.install_cli()
        status = subprocess.check_output(["ukey", "status"], text=True)
        self.assertIn('"enabled": false', status)
        self.assertEqual(self.config.read_bytes(), original)

    def test_conflicting_second_command_does_not_leave_half_an_install(self):
        self.bin.mkdir()
        other = self.bin / "ukeyctl"
        other.write_text("another program")
        self.assertNotEqual(self.install_cli(check=False).returncode, 0)
        self.assertFalse((self.bin / "ukey").is_symlink())
        self.assertEqual(other.read_text(), "another program")

    def test_service_constructor_and_hub_agree_on_saved_state(self):
        ukey_config.save_config({"enabled": False, "auto_lock": True, "wireless": True})
        original = self.config.read_bytes()
        args = ukey_daemon.build_parser().parse_args(["--no-wireless", "--config", str(self.config)])
        cfg = ukey_config.resolve_config(args, path=self.config, create=True)
        for key, value in cfg.to_dict().items():
            setattr(args, key, value)
        with patch.object(ukey_daemon.Ctap2Engine, "_load_credentials"):
            daemon = ukey_daemon.UKeyDaemon(args)
        status = daemon.web_server.get_status_payload()
        self.assertFalse(status["enabled"])
        self.assertTrue(status["auto_lock"])
        self.assertEqual(status["lan_ip"], "127.0.0.1")
        self.assertEqual(self.config.read_bytes(), original)

    def test_explicit_config_selects_the_pairing_and_credential_directory(self):
        config = self.directory / "separate" / "config.json"
        args = ukey_daemon.build_parser().parse_args(["--config", str(config)])
        cfg = ukey_config.resolve_config(args, path=config, create=True)
        for key, value in cfg.to_dict().items():
            setattr(args, key, value)
        with patch.dict(os.environ):
            os.environ.pop("UKEY_PAIRING_PATH", None)
            daemon = ukey_daemon.UKeyDaemon(args)
        self.assertEqual(daemon.pairing_manager.path, config.with_name("pairing.json"))
        self.assertEqual(Path(daemon.ctap._cred_file), config.with_name("credentials.json"))

    def test_stopped_service_offers_recovery_without_querying_hub(self):
        command = runpy.run_path(str(ROOT / "scripts/ukeyctl"))["cmd_status"]
        with patch.dict(command.__globals__, {"_service_state": lambda: "inactive",
                                              "_api_call": self.fail, "find_hidraw": lambda _: None}):
            with contextlib.redirect_stdout(io.StringIO()) as stream:
                self.assertEqual(command(argparse.Namespace()), 0)
        self.assertIn("systemctl --user start ukey.service", stream.getvalue())
