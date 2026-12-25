# TrajectDB Python SDK

The [Python HTTP client](https://github.com/future-agi/trajectdb/blob/main/sdk/python/trajectdb.py)
uses the Python standard library. Use [Python 3.9 or later](https://github.com/future-agi/trajectdb/blob/main/sdk/python/pyproject.toml).
In a virtual environment, install it from the root of a checkout of this repository.

<!-- illustrative -->
```bash
python3 -m pip install ./sdk/python
```

Set `TRAJECTDB_URL` to your server and `TRAJECTDB_API_KEY` to that server's
read key. Use HTTPS outside an isolated local demo. The SDK sends the key as
a bearer token.

<!-- test -->
```python
import os
from trajectdb import TrajectClient

with TrajectClient(os.environ["TRAJECTDB_URL"], api_key=os.environ["TRAJECTDB_API_KEY"]) as client:
    result = client.query("SELECT count(*) AS n FROM spans")
    print(result["rows"][0]["n"])
```

| Method | Endpoint | Required access |
| --- | --- | --- |
| `query` with SELECT | POST /api/v1/query | Read on referenced tables |
| `ingest_span` | POST /api/v1/spans | Write on spans |
| `ingest_spans` | POST /api/v1/spans/batch | Write on spans |

**Span context manager.** `client.span(...)` copies `input_messages` when the
`with` block starts (in both sync and batch modes), so messages appended to the
caller's list inside or after the block are not recorded on that span. Store the
model answer in `sp["output_text"]`, and assign `sp["input_messages"] = ...`
inside the block to replace the prompt.

**Training datasets.** The package also installs the
[`trajectdb_dlpack`](https://github.com/future-agi/trajectdb/blob/main/sdk/python/trajectdb_dlpack.py)
module. It provides `TrajectDbRlvrIterableDataset` for PyTorch,
`TrajectDbGrainSource` for JAX Grain and `TrajectDbRayDatasource` for Ray Data.
Importing it needs no third-party package. Without PyTorch,
`TrajectDbRlvrIterableDataset` uses a plain Python base class. Install the
`torch` extra (`python3 -m pip install './sdk/python[torch]'`) to pass it to a
PyTorch `DataLoader`.

<!-- illustrative -->
```python
from trajectdb_dlpack import (
    TrajectDbGrainSource,
    TrajectDbRayDatasource,
    TrajectDbRlvrIterableDataset,
)
```

**Embedded mode** requires a native library separate from this package.
Build it from a matching checkout with `cargo build --locked --release --lib`.
Set `TRAJECTDB_LIB_PATH` to the absolute path of `libtrajectdb.so` on Linux
or `libtrajectdb.dylib` on macOS. Use a context manager with `trajectdb.open()`
to close the database and save a single-file bundle.
