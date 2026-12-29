# curlike — contributor orientation

| Shipped header | Covers |
| --- | --- |
| [`src/curlike/AGENTS.md`](src/curlike/AGENTS.md) | the command, its entry points, settings and curl-compatibility contract |

## Layout

- `src/curlike/__init__.py` — `main` / `run_fallback` (what `pycurl` and `__main__.py` run) and the launcher helpers. The
  options are duho mixin groups, one module per group (`request`, `body`,
  `output`, `writeout`, `tls`, `connection`, `cookies`), composed in
  `options.CurlCmd`. `transfer` runs the request; `unsupported` declares
  the refused flags.
- `tests/` — pytest. `test_curl_parity.py` runs curlike and the real curl
  on the same command against raw-socket servers, and is skipped without a
  real curl. `test_proxy_auth.py` and `test_jars_proxy.py` hold fake proxies
  and gateways that other modules import.

## Environment

Python 3.9 or later; venvs under `.pyvenv/<version>-<os>-<arch>/`
(`dotagents pyvenv`):

```bash
.pyvenv/<tag>/Scripts/python -m pip install -e ".[dev]"
```

## Checks

```bash
.pyvenv/<tag>/Scripts/python -m pytest -q        # about 7 minutes; warnings are errors but ResourceWarning
.pyvenv/<tag>/Scripts/python -m black --check src tests
```

## Conventions

- Every write to stdout goes through `output.Stdout`, which buffers 4096
  bytes the way the C library under curl does. That buffering decides which
  of curl's exit-23 messages applies.
- curlike answers as one curl version, the one its `User-Agent` names. An answer
  is measured against a real build of that curl, never inferred from its source
  alone.
- Settings are read through `syshttp.env.HTTPEnv`, never `os.environ` by name:
  each is a full variable name read under every prefix of `SYSHTTP_PREFIX`.
  curl's own variables (`CURL_CA_BUNDLE`, `HOME`, `COLUMNS`) are read as curl
  names them, under no prefix.

## Releasing

See `README.md` → Releasing.
