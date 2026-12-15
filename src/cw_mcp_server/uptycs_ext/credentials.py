#!/usr/bin/env python3

# Uptycs fork extension.
# SPDX-License-Identifier: Apache-2.0

"""Per-call AWS credentials and the --no-default-creds mode.

Upstream's tool and resource classes build their clients with
``boto3.Session(profile_name=..., region_name=...)``. Instead of editing those
classes, ``install_boto3_shim()`` replaces the ``boto3`` name in their modules
with ``CredentialAwareBoto3``. ``Session(...)`` then:

1. uses credentials set for the current tool call by
   ``explicit_credentials()`` (e.g. from Juno's AssumeRole), else
2. with --no-default-creds, returns a session whose clients raise on use, so
   the default credential chain (env vars, instance role, ...) is never used,
3. otherwise behaves exactly like ``boto3.Session``.
"""

import contextvars
import types
from contextlib import contextmanager
from typing import Iterable, Iterator, Optional

import boto3

NO_CREDENTIALS_MESSAGE = (
    "No credentials provided. When --no-default-creds is set, "
    "aws_access_key_id and aws_secret_access_key must be provided."
)

_explicit_credentials: contextvars.ContextVar[Optional[dict]] = contextvars.ContextVar(
    "uptycs_explicit_aws_credentials", default=None
)
_no_default_creds = False


def set_no_default_creds(enabled: bool) -> None:
    global _no_default_creds
    _no_default_creds = enabled


def is_no_default_creds() -> bool:
    return _no_default_creds


@contextmanager
def explicit_credentials(
    aws_access_key_id: Optional[str] = None,
    aws_secret_access_key: Optional[str] = None,
    aws_session_token: Optional[str] = None,
) -> Iterator[None]:
    """Use the given credentials for boto3 sessions created in this context.

    Credentials apply only when both the key ID and the secret are given.
    """
    if not (aws_access_key_id and aws_secret_access_key):
        yield
        return
    token = _explicit_credentials.set(
        {
            "aws_access_key_id": aws_access_key_id,
            "aws_secret_access_key": aws_secret_access_key,
            "aws_session_token": aws_session_token,
        }
    )
    try:
        yield
    finally:
        _explicit_credentials.reset(token)


class _NoCredentials:
    """Session/client stand-in that fails on use instead of on creation.

    Upstream classes create their client in ``__init__`` (including the
    module-level instances built at server import), so failing here would
    crash startup. The error surfaces when a tool or resource makes a call.
    """

    def client(self, *args, **kwargs) -> "_NoCredentials":
        return self

    def __getattr__(self, name):
        raise ValueError(NO_CREDENTIALS_MESSAGE)


class CredentialAwareBoto3:
    """Replaces the ``boto3`` module inside upstream class modules."""

    def __getattr__(self, name):
        return getattr(boto3, name)

    def Session(self, *args, **kwargs):  # noqa: N802  (mirrors boto3.Session)
        creds = _explicit_credentials.get()
        if creds:
            return boto3.Session(region_name=kwargs.get("region_name"), **creds)
        if _no_default_creds and not kwargs.get("aws_access_key_id"):
            return _NoCredentials()
        return boto3.Session(*args, **kwargs)


_SHIM = CredentialAwareBoto3()


def install_boto3_shim(modules: Iterable[types.ModuleType]) -> None:
    """Point each module's ``boto3`` name at the credential-aware shim."""
    for module in modules:
        current = getattr(module, "boto3", None)
        if current is _SHIM:
            continue
        if current is not boto3:
            raise RuntimeError(
                f"uptycs_ext: {module.__name__} no longer uses 'import boto3'; "
                "update uptycs_ext.credentials for per-call credentials"
            )
        module.boto3 = _SHIM
