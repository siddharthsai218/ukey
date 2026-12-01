"""Run the phone and laptop encoders against the same python-fido2 reference data."""
import hashlib
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "daemon"))
from ukey_es256 import registration_data


class ApprovalVectorTest(unittest.TestCase):
    def test_registration_bytes_match_phone_fixture(self):
        path = ROOT / "android/app/src/test/resources/approval.properties"
        vector = dict(line.split("=", 1) for line in path.read_text().splitlines()
                      if line and not line.startswith("#"))
        fields = (bytes.fromhex(vector[key]) for key in ("aaguid", "id", "x", "y"))
        data = registration_data(vector["rp"], int(vector["counter"]), *fields)
        self.assertEqual(data.hex(), vector["registration"])
        self.assertEqual(hashlib.sha256(data + bytes.fromhex(vector["challenge"])).hexdigest(),
                         vector["regDigest"])
