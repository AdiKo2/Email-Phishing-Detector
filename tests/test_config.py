import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config  # noqa: E402

AWS_VARS = ("DB_SECRET_ARN", "RECIPIENT_HMAC_KEY_PARAM", "DB_USER", "DB_PASSWORD",
            "RECIPIENT_HMAC_KEY", "DB_HOST", "DB_PORT", "DB_NAME")


class ConfigTest(unittest.TestCase):
    def setUp(self):
        config.clear_cache()
        patcher = mock.patch.dict("os.environ", {}, clear=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(config.clear_cache)
        import os
        for name in AWS_VARS:
            os.environ.pop(name, None)

    def env(self, **kw):
        import os
        os.environ.update(kw)

    def test_env_path(self):
        self.env(DB_HOST="h", DB_PORT="1", DB_NAME="n", DB_USER="u", DB_PASSWORD="p",
                 RECIPIENT_HMAC_KEY="k")
        self.assertEqual(config.get_db_settings(), ("h", "1", "n"))
        self.assertEqual(config.get_db_credentials(), ("u", "p"))
        self.assertEqual(config.get_hmac_key(), b"k")

    def test_missing_hmac_key_errors(self):
        with self.assertRaises(config.ConfigError):
            config.get_hmac_key()

    def test_aws_db_credentials_cached_and_refreshable(self):
        self.env(DB_SECRET_ARN="arn:x", DB_USER="ignored", DB_PASSWORD="ignored")
        client = mock.Mock()
        client.get_secret_value.side_effect = [
            {"SecretString": json.dumps({"username": "a", "password": "one"})},
            {"SecretString": json.dumps({"username": "a", "password": "two"})},
        ]
        with mock.patch.object(config, "_aws_client", return_value=client) as make:
            self.assertEqual(config.get_db_credentials(), ("a", "one"))
            self.assertEqual(config.get_db_credentials(), ("a", "one"))
            self.assertEqual(client.get_secret_value.call_count, 1)
            make.assert_called_with("secretsmanager")
            self.assertEqual(config.refresh_db_credentials(), ("a", "two"))
            self.assertEqual(config.get_db_credentials(), ("a", "two"))
        client.get_secret_value.assert_called_with(SecretId="arn:x")

    def test_aws_hmac_key_from_ssm_with_decryption(self):
        self.env(RECIPIENT_HMAC_KEY_PARAM="/p/key", RECIPIENT_HMAC_KEY="ignored")
        client = mock.Mock()
        client.get_parameter.return_value = {"Parameter": {"Value": "ssm-key"}}
        with mock.patch.object(config, "_aws_client", return_value=client) as make:
            self.assertEqual(config.get_hmac_key(), b"ssm-key")
            self.assertEqual(config.get_hmac_key(), b"ssm-key")
            make.assert_called_once_with("ssm")
        client.get_parameter.assert_called_once_with(Name="/p/key", WithDecryption=True)

    def test_aws_fetch_failure_raises_without_fallback(self):
        self.env(DB_SECRET_ARN="arn:x", RECIPIENT_HMAC_KEY_PARAM="/p/key",
                 DB_USER="u", DB_PASSWORD="p", RECIPIENT_HMAC_KEY="k")
        client = mock.Mock()
        client.get_secret_value.side_effect = RuntimeError("secret-leak-sentinel")
        client.get_parameter.side_effect = RuntimeError("boom")
        with mock.patch.object(config, "_aws_client", return_value=client):
            with self.assertRaises(config.ConfigError) as ctx:
                config.get_db_credentials()
            self.assertNotIn("secret-leak-sentinel", str(ctx.exception))
            with self.assertRaises(config.ConfigError):
                config.get_hmac_key()

    def test_env_path_never_imports_boto3(self):
        self.env(DB_USER="u", DB_PASSWORD="p", RECIPIENT_HMAC_KEY="k")
        with mock.patch.object(config, "_aws_client", side_effect=AssertionError("AWS called")):
            config.get_db_credentials()
            config.get_hmac_key()


if __name__ == "__main__":
    unittest.main()
