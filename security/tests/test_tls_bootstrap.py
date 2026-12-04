import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('bootstrap', ROOT / 'security/bootstrap_tls.py')
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class TrustTests(unittest.TestCase):
    def test_real_incident_roots_are_rejected(self):
        for filename in ('emsign-g3.pem', 'aaa.pem'):
            with self.subTest(root=filename):
                pem = (Path(__file__).parent / 'fixtures' / filename).read_text()
                self.assertTrue(policy.fingerprints(pem) <= policy.BLOCKED)
                with self.assertRaisesRegex(ValueError, 'incident CA paths'):
                    policy.verify_bundle(pem, filename)

    def test_empty_bundle_cannot_pass(self):
        with self.assertRaises(ValueError):
            policy.verify_bundle('', 'empty')

    def test_narrow_build_context_copies_match_policy(self):
        expected = (ROOT / 'security/bootstrap_tls.py').read_bytes()
        for directory in ('SecurityContainer', 'DevelopmentContainer', 'ModelGateway'):
            self.assertEqual((ROOT / directory / 'bootstrap_tls.py').read_bytes(), expected)
