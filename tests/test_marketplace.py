import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".github", "scripts"))

import publish_marketplace as pm  # noqa: E402


class TotpTests(unittest.TestCase):
    # RFC 6238 appendix B, SHA-1 key "12345678901234567890"; the 6-digit code is the last 6 of the 8-digit one.
    KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    def test_rfc_6238_vectors(self):
        for now, expected in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (2000000000, "279037")):
            with self.subTest(now=now):
                self.assertEqual(pm.totp(self.KEY, now=now), expected)

    def test_setup_key_as_shown_with_spaces_and_lowercase(self):
        shown = "gezd gnbv gy3t qojq gezd gnbv gy3t qojq"
        self.assertEqual(pm.totp(shown, now=59), "287082")

    def test_missing_secrets_warn_without_a_browser(self):
        env = {"REPOSITORY": "flisk-sh/codeql-rattle", "TAG": "v0.0.0-test"}
        original_check = pm.on_marketplace
        pm.on_marketplace = lambda repository, tag: False
        try:
            saved = {k: os.environ.pop(k, None) for k in ("MARKETPLACE_LOGIN", "MARKETPLACE_PASSWORD", "MARKETPLACE_TOTP_SECRET")}
            os.environ.update(env)
            self.assertEqual(pm.main(), 0)
        finally:
            pm.on_marketplace = original_check
            for k in env:
                os.environ.pop(k, None)
            for k, v in saved.items():
                if v is not None:
                    os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
