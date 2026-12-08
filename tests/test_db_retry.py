import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    import psycopg
    import db
except ModuleNotFoundError:  # psycopg only installed in the Docker image / venv
    psycopg = db = None

AUTH = psycopg.OperationalError('FATAL:  password authentication failed for user "x"') if psycopg else None


@unittest.skipIf(psycopg is None, "psycopg not installed")
class ConnectRetryTest(unittest.TestCase):
    def patches(self, connect_effects):
        return (
            mock.patch.object(db.config, "get_db_settings", return_value=("h", "1", "n")),
            mock.patch.object(db.config, "get_db_credentials", return_value=("u", "p")),
            mock.patch.object(db.config, "refresh_db_credentials"),
            mock.patch.object(db.psycopg, "connect", side_effect=connect_effects),
        )

    def test_retries_once_after_auth_failure(self):
        p = self.patches([AUTH, "conn"])
        with p[0], p[1], p[2] as refresh, p[3] as connect:
            self.assertEqual(db.connect(), "conn")
            refresh.assert_called_once()
            self.assertEqual(connect.call_count, 2)

    def test_second_auth_failure_raises(self):
        p = self.patches([AUTH, AUTH])
        with p[0], p[1], p[2] as refresh, p[3]:
            with self.assertRaises(psycopg.OperationalError):
                db.connect()
            refresh.assert_called_once()

    def test_other_errors_not_retried(self):
        p = self.patches([psycopg.OperationalError("connection refused")])
        with p[0], p[1], p[2] as refresh, p[3]:
            with self.assertRaises(psycopg.OperationalError):
                db.connect()
            refresh.assert_not_called()


if __name__ == "__main__":
    unittest.main()
