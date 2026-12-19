"""Pytest bootstrap handling upstream Starlette <1 / AnyIO 4.16+ import-time alias deprecation."""

from __future__ import annotations

import warnings

# Starlette <1 references anyio.abc.BlockingPortal in a module-level type alias inside
# starlette.testclient at import time, which emits a DeprecationWarning on AnyIO >=4.16.
# Pre-importing starlette.testclient with a strictly scoped filter keeps `pytest -W error`
# fully enforced across starlette_paymos and all runtime test execution.
with warnings.catch_warnings():
    warnings.filterwarnings(
        "ignore",
        message=r"^The anyio\.abc\.BlockingPortal alias is deprecated",
        category=DeprecationWarning,
    )
    import starlette.testclient as _starlette_testclient

assert _starlette_testclient is not None
