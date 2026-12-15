#!/usr/bin/env python3

# Uptycs fork extension.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the Uptycs fork extensions (src/cw_mcp_server/uptycs_ext).

These guard the hooks into upstream code: if an upstream sync changes what
uptycs_ext relies on, these fail instead of the server silently falling back
to upstream behaviour (or to the default AWS credential chain).

Run: uv run --with pytest --with pytest-asyncio pytest tests/uptycs_ext
"""

import importlib
import json
import pkgutil

import boto3
import pytest

import cw_mcp_server
from cw_mcp_server import server
from cw_mcp_server import uptycs_ext
from cw_mcp_server.resources.cloudwatch_logs_resource import CloudWatchLogsResource
from cw_mcp_server.tools.search_tools import CloudWatchLogsSearchTools
from cw_mcp_server.uptycs_ext import credentials
from cw_mcp_server.uptycs_ext.tools import CREDENTIAL_PARAMS, JUNO_TOOLS

CREDS = {
    "aws_access_key_id": "AKIAUPTYCSTEST",
    "aws_secret_access_key": "secret",
    "aws_session_token": "token",
}


@pytest.fixture(autouse=True)
def _reset_no_default_creds():
    yield
    credentials.set_no_default_creds(False)


def _client_access_key(client) -> str:
    return client._request_signer._credentials.access_key


def test_every_boto3_module_is_credential_aware():
    """New upstream modules that create boto3 sessions must be covered too."""
    covered = set(uptycs_ext.CREDENTIAL_AWARE_MODULES)
    for info in pkgutil.walk_packages(cw_mcp_server.__path__, "cw_mcp_server."):
        if info.name.startswith("cw_mcp_server.uptycs_ext"):
            continue
        module = importlib.import_module(info.name)
        if getattr(module, "boto3", None) in (boto3, credentials._SHIM):
            assert module in covered, info.name
    for module in covered:
        assert module.boto3 is credentials._SHIM, module.__name__


@pytest.mark.asyncio
async def test_juno_tools_replace_upstream_tools():
    tools = {tool.name: tool for tool in await server.mcp.list_tools()}
    for func, _, _ in JUNO_TOOLS:
        schema = tools[func.__name__].inputSchema
        assert {"account_id", "region"} <= set(schema["required"]), func.__name__
        assert set(CREDENTIAL_PARAMS) <= set(schema["properties"]), func.__name__


def test_explicit_credentials_reach_the_client():
    with credentials.explicit_credentials(**CREDS):
        tools = CloudWatchLogsSearchTools(region_name="us-east-1")
    assert _client_access_key(tools.logs_client) == CREDS["aws_access_key_id"]
    assert tools.logs_client.meta.region_name == "us-east-1"


def test_partial_credentials_are_ignored():
    with credentials.explicit_credentials(aws_access_key_id="only-key"):
        assert credentials._explicit_credentials.get() is None


def test_no_default_creds_never_uses_default_chain(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIADEFAULTCHAIN")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "default")
    credentials.set_no_default_creds(True)

    resource = CloudWatchLogsResource(region_name="us-east-1")  # must not raise
    with pytest.raises(ValueError, match="No credentials provided"):
        resource.logs_client.describe_log_groups()

    with credentials.explicit_credentials(**CREDS):
        resource = CloudWatchLogsResource(region_name="us-east-1")
    assert _client_access_key(resource.logs_client) == CREDS["aws_access_key_id"]


def test_default_chain_without_flag(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIADEFAULTCHAIN")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "default")
    resource = CloudWatchLogsResource(region_name="us-east-1")
    assert _client_access_key(resource.logs_client) == "AKIADEFAULTCHAIN"


@pytest.mark.asyncio
async def test_tool_call_uses_per_call_credentials(monkeypatch):
    seen = {}

    def fake_get_log_groups(self, prefix=None, limit=50, next_token=None):
        seen["access_key"] = _client_access_key(self.logs_client)
        seen["region"] = self.logs_client.meta.region_name
        seen["kwargs"] = {"prefix": prefix, "limit": limit}
        return json.dumps({"ok": True})

    monkeypatch.setattr(CloudWatchLogsResource, "get_log_groups", fake_get_log_groups)
    credentials.set_no_default_creds(True)

    await server.mcp.call_tool(
        "list_log_groups",
        {
            "account_id": "123456789012",
            "region": "eu-west-1",
            "prefix": "/aws",
            **CREDS,
        },
    )
    assert seen == {
        "access_key": CREDS["aws_access_key_id"],
        "region": "eu-west-1",
        "kwargs": {"prefix": "/aws", "limit": 50},
    }


def test_no_default_creds_flag_parsing():
    assert uptycs_ext.parse_args(["--no-default-creds", "--stateless"]).no_default_creds
    assert not uptycs_ext.parse_args(["--profile", "x"]).no_default_creds


def test_install_fails_loudly_if_upstream_stops_using_boto3_module():
    import types

    module = types.ModuleType("fake_upstream")
    module.Session = boto3.Session
    with pytest.raises(RuntimeError):
        credentials.install_boto3_shim([module])
