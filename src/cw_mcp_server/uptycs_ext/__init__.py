#!/usr/bin/env python3

# Uptycs fork extension.
# SPDX-License-Identifier: Apache-2.0

"""Uptycs fork extensions for the CloudWatch Logs MCP server.

All Uptycs-specific behaviour lives in this package, so upstream files stay
identical to awslabs/Log-Analyzer-with-MCP and syncs merge cleanly.
``server.py`` carries a single hook that calls ``install(globals())``.
See README.md in this directory.
"""

import argparse
from typing import Any, MutableMapping

from ..resources import cloudwatch_logs_resource
from ..tools import analysis_tools, correlation_tools, search_tools
from .credentials import install_boto3_shim, set_no_default_creds
from .tools import register_tools

# Upstream modules whose ``boto3.Session(...)`` calls get per-call credentials.
CREDENTIAL_AWARE_MODULES = [
    cloudwatch_logs_resource,
    search_tools,
    analysis_tools,
    correlation_tools,
]

# Module-level instances server.py builds at import time.
SERVER_INSTANCES = (
    "cw_resource",
    "search_tools",
    "analysis_tools",
    "correlation_tools",
)


def parse_args(argv=None) -> argparse.Namespace:
    """Parse fork-only CLI flags (upstream's parser ignores unknown args)."""
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument(
        "--no-default-creds",
        action="store_true",
        default=False,
        help="Disable default credential chain; require per-call credentials",
    )
    args, _ = parser.parse_known_args(argv)
    return args


def install(server_globals: MutableMapping[str, Any], argv=None) -> None:
    """Install the fork extensions into ``cw_mcp_server.server``'s namespace."""
    args = parse_args(argv)
    set_no_default_creds(args.no_default_creds)
    install_boto3_shim(CREDENTIAL_AWARE_MODULES)

    # server.py built these before this hook ran; rebuild them so they go
    # through the shim (their clients must not use the default credential
    # chain with --no-default-creds).
    for name in SERVER_INSTANCES:
        instance = server_globals[name]
        server_globals[name] = type(instance)(
            profile_name=instance.profile_name, region_name=instance.region_name
        )

    register_tools(server_globals["mcp"], server_globals["with_aws_config"])
