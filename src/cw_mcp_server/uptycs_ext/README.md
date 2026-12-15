# Uptycs fork extensions

All Uptycs-specific behaviour lives in this package, so upstream files stay
identical to `awslabs/Log-Analyzer-with-MCP` and syncs merge cleanly.

## What the fork adds

| Feature | Location |
|---|---|
| Per-call AWS credentials (`aws_access_key_id`, `aws_secret_access_key`, `aws_session_token`, e.g. from Juno's AssumeRole) | `credentials.py`, `tools.py` |
| Required `account_id` / `region` params on every tool (Juno schema) | `tools.py` |
| `--no-default-creds`: never use the default AWS credential chain | `credentials.py`, `__init__.py` |
| Fork tests | `tests/uptycs_ext/` |

The only edit to an upstream file is one hook in `src/cw_mcp_server/server.py`,
just above `def main()`:

```python
# Uptycs fork hook (only fork change in this file) - see uptycs_ext/README.md
from .uptycs_ext import install as _install_uptycs_ext  # noqa: E402

_install_uptycs_ext(globals())
```

## How it works

- `credentials.install_boto3_shim()` replaces the `boto3` name in upstream's
  tool/resource modules with `CredentialAwareBoto3`. Its `Session(...)` uses the
  credentials of the current tool call if there are any. Otherwise, with
  `--no-default-creds`, it returns a session whose clients raise
  `No credentials provided` on use; without the flag it behaves like
  `boto3.Session`.
- `tools.register_tools()` removes upstream's 7 tools and registers the Juno
  versions under the same names. Each one wraps upstream's `with_aws_config`,
  so profile/region handling and the tool classes stay upstream's.
- `install()` rebuilds the module-level instances `server.py` creates at import
  (`cw_resource`, ...) so they also go through the shim.
- `--no-default-creds` is parsed by the fork's own parser. Upstream's parser
  ignores unknown arguments, so the flag isn't listed in `--help`.

## Syncing upstream

```bash
git fetch upstream
git checkout -b sync-upstream-YYYYMMDD origin/main
git merge upstream/main
uv run --with pytest --with pytest-asyncio pytest tests/uptycs_ext -o asyncio_mode=auto
```

If `server.py` conflicts, take upstream's version and re-add the hook. If
upstream changes a tool's parameters or docstring, mirror that in `tools.py`.
The tests fail if upstream renames a tool, stops using `import boto3` in a
covered module, or adds a new module that creates boto3 sessions.
