"""All settings and secrets. The only module that reads settings from the environment
or calls AWS (cli.py reads its own local dev key; detector.py reads nothing).

Local: DB_USER / DB_PASSWORD / RECIPIENT_HMAC_KEY from the environment.
AWS:   DB_SECRET_ARN (Secrets Manager, JSON username+password) and
       RECIPIENT_HMAC_KEY_PARAM (SSM SecureString name). boto3 default credential
       chain and standard AWS_REGION / AWS_DEFAULT_REGION. Secret values are cached
       in memory only and never logged.
"""
import json
import os
import threading
from typing import Optional

_lock = threading.Lock()
_db_credentials: Optional[tuple] = None
_hmac_key: Optional[bytes] = None


class ConfigError(RuntimeError):
    """A setting or secret could not be obtained. Messages never contain secret values."""


def _aws_client(service: str):
    import boto3  # lazy: only needed on AWS
    return boto3.client(service)


def get_db_settings() -> tuple:
    """(host, port, dbname): plain, non-secret environment variables."""
    return (
        os.getenv("DB_HOST", "localhost"),
        os.getenv("DB_PORT", "5432"),
        os.getenv("DB_NAME", "phishing"),
    )


def get_keywords_file() -> Optional[str]:
    return os.getenv("DETECTOR_KEYWORDS_FILE")


def _fetch_db_credentials() -> tuple:
    arn = os.getenv("DB_SECRET_ARN")
    if not arn:
        return os.getenv("DB_USER", "phishing"), os.getenv("DB_PASSWORD", "")
    try:
        response = _aws_client("secretsmanager").get_secret_value(SecretId=arn)
        secret = json.loads(response["SecretString"])
        return secret["username"], secret["password"]
    except Exception as exc:  # no fallback to defaults on AWS
        raise ConfigError(
            f"Could not fetch DB credentials from Secrets Manager ({type(exc).__name__})"
        ) from None


def get_db_credentials() -> tuple:
    """(user, password), fetched once and cached."""
    global _db_credentials
    with _lock:
        if _db_credentials is None:
            _db_credentials = _fetch_db_credentials()
        return _db_credentials


def refresh_db_credentials() -> tuple:
    """Drop the cache and fetch again (the managed password may have rotated)."""
    global _db_credentials
    with _lock:
        _db_credentials = _fetch_db_credentials()
        return _db_credentials


def _fetch_hmac_key() -> bytes:
    name = os.getenv("RECIPIENT_HMAC_KEY_PARAM")
    if not name:
        value = os.getenv("RECIPIENT_HMAC_KEY", "")
        if not value:
            raise ConfigError("RECIPIENT_HMAC_KEY is not set")
        return value.encode("utf-8")
    try:
        response = _aws_client("ssm").get_parameter(Name=name, WithDecryption=True)
        return response["Parameter"]["Value"].encode("utf-8")
    except Exception as exc:
        raise ConfigError(
            f"Could not fetch HMAC key from SSM Parameter Store ({type(exc).__name__})"
        ) from None


def get_hmac_key() -> bytes:
    """HMAC key for recipient_hash, fetched once and cached."""
    global _hmac_key
    with _lock:
        if _hmac_key is None:
            _hmac_key = _fetch_hmac_key()
        return _hmac_key


def clear_cache() -> None:
    """Forget cached secrets (used by tests)."""
    global _db_credentials, _hmac_key
    with _lock:
        _db_credentials = _hmac_key = None
