#!/usr/bin/env python3

# Uptycs fork extension.
# SPDX-License-Identifier: Apache-2.0

"""Juno versions of the CloudWatch Logs tools.

They replace the upstream tools of the same name. Differences from upstream:

* ``account_id`` and ``region`` are required (Juno resolves credentials per
  account; ``account_id`` itself is not used by the tool).
* ``aws_access_key_id`` / ``aws_secret_access_key`` / ``aws_session_token``
  pass per-call credentials (e.g. from Juno's AssumeRole).

The function bodies are ``pass``: as upstream, the work is done by the tool
classes via upstream's ``with_aws_config`` (applied in ``register_tools``).
"""

from functools import wraps
from typing import Any, Callable, List

from ..resources.cloudwatch_logs_resource import CloudWatchLogsResource
from ..tools.analysis_tools import CloudWatchLogsAnalysisTools
from ..tools.correlation_tools import CloudWatchLogsCorrelationTools
from ..tools.search_tools import CloudWatchLogsSearchTools
from .credentials import explicit_credentials

CREDENTIAL_PARAMS = ("aws_access_key_id", "aws_secret_access_key", "aws_session_token")


def with_explicit_credentials(func: Callable) -> Callable:
    """Pop ``account_id`` and credential params, and apply the credentials."""

    @wraps(func)
    async def wrapper(*args, **kwargs) -> Any:
        kwargs.pop("account_id", None)
        creds = {name: kwargs.pop(name, None) for name in CREDENTIAL_PARAMS}
        with explicit_credentials(**creds):
            return await func(*args, **kwargs)

    return wrapper


async def list_log_groups(
    account_id: str,
    region: str,
    prefix: str = None,
    limit: int = 50,
    next_token: str = None,
    profile: str = None,
    aws_access_key_id: str = None,
    aws_secret_access_key: str = None,
    aws_session_token: str = None,
) -> str:
    """
    List available CloudWatch log groups with optional filtering by prefix.

    Args:
        account_id: AWS account ID for the target account
        region: AWS region name (e.g., us-east-1, eu-west-1)
        prefix: Optional prefix to filter log groups by name
        limit: Maximum number of log groups to return (default: 50)
        next_token: Token for pagination to get the next set of results

    Returns:
        JSON string with log groups information
    """
    pass


async def search_logs(
    account_id: str,
    region: str,
    log_group_name: str,
    query: str,
    hours: int = 24,
    start_time: str = None,
    end_time: str = None,
    profile: str = None,
    aws_access_key_id: str = None,
    aws_secret_access_key: str = None,
    aws_session_token: str = None,
) -> str:
    """
    Search logs using CloudWatch Logs Insights query.

    Args:
        account_id: AWS account ID for the target account
        region: AWS region name (e.g., us-east-1, eu-west-1)
        log_group_name: The log group to search
        query: CloudWatch Logs Insights query syntax
        hours: Number of hours to look back
        start_time: Optional ISO8601 start time. Naive (offset-less) values are
            interpreted as UTC; explicit offsets (e.g. "Z" or "+09:00") are honored.
        end_time: Optional ISO8601 end time. Naive (offset-less) values are
            interpreted as UTC; explicit offsets (e.g. "Z" or "+09:00") are honored.

    Returns:
        JSON string with search results
    """
    pass


async def search_logs_multi(
    account_id: str,
    region: str,
    log_group_names: List[str],
    query: str,
    hours: int = 24,
    start_time: str = None,
    end_time: str = None,
    profile: str = None,
    aws_access_key_id: str = None,
    aws_secret_access_key: str = None,
    aws_session_token: str = None,
) -> str:
    """
    Search logs across multiple log groups using CloudWatch Logs Insights.

    Args:
        account_id: AWS account ID for the target account
        region: AWS region name (e.g., us-east-1, eu-west-1)
        log_group_names: List of log groups to search
        query: CloudWatch Logs Insights query in Logs Insights syntax
        hours: Number of hours to look back (default: 24)
        start_time: Optional ISO8601 start time. Naive (offset-less) values are
            interpreted as UTC; explicit offsets (e.g. "Z" or "+09:00") are honored.
        end_time: Optional ISO8601 end time. Naive (offset-less) values are
            interpreted as UTC; explicit offsets (e.g. "Z" or "+09:00") are honored.

    Returns:
        JSON string with search results
    """
    pass


async def filter_log_events(
    account_id: str,
    region: str,
    log_group_name: str,
    filter_pattern: str,
    hours: int = 24,
    start_time: str = None,
    end_time: str = None,
    profile: str = None,
    aws_access_key_id: str = None,
    aws_secret_access_key: str = None,
    aws_session_token: str = None,
) -> str:
    """
    Filter log events by pattern across all streams in a log group.

    Args:
        account_id: AWS account ID for the target account
        region: AWS region name (e.g., us-east-1, eu-west-1)
        log_group_name: The log group to filter
        filter_pattern: The pattern to search for (CloudWatch Logs filter syntax)
        hours: Number of hours to look back
        start_time: Optional ISO8601 start time. Naive (offset-less) values are
            interpreted as UTC; explicit offsets (e.g. "Z" or "+09:00") are honored.
        end_time: Optional ISO8601 end time. Naive (offset-less) values are
            interpreted as UTC; explicit offsets (e.g. "Z" or "+09:00") are honored.

    Returns:
        JSON string with filtered events
    """
    pass


async def summarize_log_activity(
    account_id: str,
    region: str,
    log_group_name: str,
    hours: int = 24,
    start_time: str = None,
    end_time: str = None,
    profile: str = None,
    aws_access_key_id: str = None,
    aws_secret_access_key: str = None,
    aws_session_token: str = None,
) -> str:
    """
    Generate a summary of log activity over a specified time period.

    Args:
        account_id: AWS account ID for the target account
        region: AWS region name (e.g., us-east-1, eu-west-1)
        log_group_name: The log group to analyze
        hours: Number of hours to look back
        start_time: Optional ISO8601 start time. Naive (offset-less) values are
            interpreted as UTC; explicit offsets (e.g. "Z" or "+09:00") are honored.
        end_time: Optional ISO8601 end time. Naive (offset-less) values are
            interpreted as UTC; explicit offsets (e.g. "Z" or "+09:00") are honored.

    Returns:
        JSON string with activity summary
    """
    pass


async def find_error_patterns(
    account_id: str,
    region: str,
    log_group_name: str,
    hours: int = 24,
    start_time: str = None,
    end_time: str = None,
    profile: str = None,
    aws_access_key_id: str = None,
    aws_secret_access_key: str = None,
    aws_session_token: str = None,
) -> str:
    """
    Find common error patterns in logs.

    Args:
        account_id: AWS account ID for the target account
        region: AWS region name (e.g., us-east-1, eu-west-1)
        log_group_name: The log group to analyze
        hours: Number of hours to look back
        start_time: Optional ISO8601 start time. Naive (offset-less) values are
            interpreted as UTC; explicit offsets (e.g. "Z" or "+09:00") are honored.
        end_time: Optional ISO8601 end time. Naive (offset-less) values are
            interpreted as UTC; explicit offsets (e.g. "Z" or "+09:00") are honored.

    Returns:
        JSON string with error patterns
    """
    pass


async def correlate_logs(
    account_id: str,
    region: str,
    log_group_names: List[str],
    search_term: str,
    hours: int = 24,
    start_time: str = None,
    end_time: str = None,
    profile: str = None,
    aws_access_key_id: str = None,
    aws_secret_access_key: str = None,
    aws_session_token: str = None,
) -> str:
    """
    Correlate logs across multiple AWS services using a common search term.

    Args:
        account_id: AWS account ID for the target account
        region: AWS region name (e.g., us-east-1, eu-west-1)
        log_group_names: List of log group names to search
        search_term: Term to search for in logs (request ID, transaction ID, etc.)
        hours: Number of hours to look back
        start_time: Optional ISO8601 start time. Naive (offset-less) values are
            interpreted as UTC; explicit offsets (e.g. "Z" or "+09:00") are honored.
        end_time: Optional ISO8601 end time. Naive (offset-less) values are
            interpreted as UTC; explicit offsets (e.g. "Z" or "+09:00") are honored.

    Returns:
        JSON string with correlated events
    """
    pass


# (tool function, tool class, tool class method if different from the name)
JUNO_TOOLS = [
    (list_log_groups, CloudWatchLogsResource, "get_log_groups"),
    (search_logs, CloudWatchLogsSearchTools, None),
    (search_logs_multi, CloudWatchLogsSearchTools, None),
    (filter_log_events, CloudWatchLogsSearchTools, None),
    (summarize_log_activity, CloudWatchLogsAnalysisTools, None),
    (find_error_patterns, CloudWatchLogsAnalysisTools, None),
    (correlate_logs, CloudWatchLogsCorrelationTools, None),
]


def register_tools(mcp, with_aws_config: Callable) -> None:
    """Replace upstream's tools with the Juno versions on ``mcp``."""
    for func, tool_class, method_name in JUNO_TOOLS:
        try:
            mcp.remove_tool(func.__name__)
        except Exception as e:
            raise RuntimeError(
                f"uptycs_ext: upstream no longer registers tool '{func.__name__}'; "
                "update uptycs_ext.tools.JUNO_TOOLS"
            ) from e
        tool = with_explicit_credentials(with_aws_config(tool_class, method_name)(func))
        mcp.tool()(tool)
