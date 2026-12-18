# KL-Lang (`kl-engine`)

[![CI](https://github.com/Karthik8639-collab/KL-Lang/actions/workflows/ci.yml/badge.svg)](https://github.com/Karthik8639-collab/KL-Lang/actions/workflows/ci.yml)
[![Release v1.0.0](https://img.shields.io/badge/release-v1.0.0-blue.svg)](CHANGELOG.md)
[![License: Apache-2.0 (pyproject.toml)](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](pyproject.toml)

A Python-first typed IDL, AST-sandboxed policy guard, and experimental `.klb` frame format for validating AI agent tool calls—with multi-target schema export stubs and minimal single-threshold WASM guard generation.

---

## What KL-Lang v1.0.0 Can Do Right Now

- **Typed IDL & Schema/Type Export Stubs (`kl/engine.py`, `kl/agent_bridge.py`):** Generates Python dataclasses, Rust `serde` structs, TypeScript interfaces, Go structs, OpenAI Function Calling JSON, and Anthropic MCP tool schemas from single-`SCHEMA`, single-parameter `ACTION` `.kl` contracts.
- **Experimental `.klb` Binary VTable Frame (`KLCodec`):** Encodes `@1`, `@2` tagged fields at 8-byte aligned offsets with a 32-byte SHA-256 schema seal, enforces `expected_seal` verification on decode, handles `List<T>` / `Map<K, V>` alignment, and rejects corrupt headers/truncations.
- **Exact Fixed-Point `KLDecimal`:** 64-bit mantissa + 8-bit scale scalar backed by Python `decimal.Decimal` (`KLDecimal("0.1") + KLDecimal("0.2") == KLDecimal("0.3")`).
- **AST-Validated Policy Guard (`KLCapabilitySandbox`):** Evaluates `GUARD`, `LET`, and `RETURN` expressions via pure-Python `ast` interpretation with node/depth/compute caps and blocked dunder/attribute/import escapes—zero raw `eval()` in `KLActionRunner`.
- **Single-Threshold `f32` WASM Guard Module (`KLWasmEmitter`):** Emits a 62-byte W3C WebAssembly `validate_guard(f32) -> i32` module verified in Node.js V8 (`tests/check_wasm.py`).
- **JSON ↔ `.klb` Gateway & MCP Demo (`KLGateway`):** Transcodes LLM JSON payloads into sealed `.klb` frames, enforces `GUARD` rules, and returns structured `SUCCESS` / `GUARD_VIOLATION` responses (`examples/06_ai_agent_mcp_demo.py`).

---

## 60-Second Quickstart

```bash
git clone https://github.com/Karthik8639-collab/KL-Lang.git
cd KL-Lang
pip install -e .

python -m kl test
python -m pytest -v
python benchmarks/run_bench.py
python examples/06_ai_agent_mcp_demo.py
```

> **Windows note:** If `kl` is not recognized after `pip install -e .` because Python's `Scripts\` folder is not on `PATH`, use `python -m kl ...` (for example `python -m kl build examples/01_ai_guard.kl`).

*(Optional, requires Node.js 20+)* Verify the emitted single-threshold `f32` `.wasm` guard executes in V8:
```bash
python tests/check_wasm.py
```

---

## Verified Benchmarks & Honest Tradeoffs

Measured by running `python benchmarks/run_bench.py` (`Python 3.14.7`, Windows AMD64):

```text
========================================================================
KL-Lang v1.0.0 Reproducible Benchmark & Fuzz Report
========================================================================
Environment   : Python 3.14.7 on Windows (AMD64)
Wire Size     : .klb = 137 bytes (incl. 32B SHA-256 seal) | compact JSON = 85 bytes
Decimal Check : KLDecimal('0.1') + KLDecimal('0.2') == KLDecimal('0.3') (exact)
Throughput    : 10,000 serialize+verify+execute cycles in 17.146s (583 ops/sec)
Peak Python   : 0.039 MB (tracemalloc traced peak)
Fuzz (seed=42): 5,000/5,000 controlled | 0 unhandled exceptions
========================================================================
```

- **Why `.klb` (137B) is larger than compact JSON (85B) here:** Every `.klb` packet includes an 8-byte frame prefix + 44-byte fixed header (with the 32-byte SHA-256 schema seal) + 8-byte VTable slots; that fixed integrity overhead only amortizes on larger payloads.
- **Why throughput is 583 ops/sec:** Each cycle runs in pure Python—serializing `.klb`, verifying SHA-256, decoding, re-parsing the expression AST, validating sandbox caps, and interpreting AST nodes with `tracemalloc` active—trading raw C/Rust speed for zero external dependencies and sandbox safety.

---

## What Changed in v1.0.0

See [CHANGELOG.md](CHANGELOG.md) for full details:
- Replaced raw `eval()` in `KLActionRunner._evaluate_expr()` with AST-node interpretation in `KLCapabilitySandbox.eval_expr()`.
- Enforced 32-byte SHA-256 `expected_seal` verification and strict magic/version/truncation checks in `KLCodec`.
- Fixed `List<T>` and `Map<K, V>` 8-byte alignment decoding in `KLCodec.unpack_value()`.
- Unified packaging under [pyproject.toml](pyproject.toml) (`kl-engine` `v1.0.0`) with [kl/__init__.py](kl/__init__.py) and [kl/__main__.py](kl/__main__.py), and removed obsolete `setup.py`, `package.json`, and `web/playground.html`.
- Added 15 `pytest` tests ([tests/test_kl_core.py](tests/test_kl_core.py)), Node.js `.wasm` verification ([tests/check_wasm.py](tests/check_wasm.py)), and Ubuntu/Windows GitHub Actions CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)).
- Replaced unverified pre-v1.0 claims with reproducible measurements from [benchmarks/run_bench.py](benchmarks/run_bench.py).

---

## Current Limitations & Roadmap

**What it doesn't do yet:**
- **Pure-Python Execution Throughput:** AST-interpreted execution (~583 ops/sec) is suited for control-plane tool validation, not high-frequency C/Rust data planes.
- **Regex-Based `.kl` Parser:** `KLCompiler.parse_kl_source()` uses regular expressions for single-`SCHEMA`, single-parameter `ACTION` contracts rather than a full tokenizer/grammar.
- **Small-Payload Binary Overhead:** Fixed `.klb` framing (8B prefix + 44B header w/ 32B seal + 8B VTable slots) makes small 4-field packets (`137B`) larger than compact JSON (`85B`).
- **Schema/Type Export Stubs Only:** Generated `.rs`, `.ts`, `.go`, and `.py` files emit data definitions (`struct`/`interface`/`dataclass`) without binary `.klb` codecs, and are not compiled in CI yet.
- **Single-Threshold `f32` WASM Guard:** `KLWasmEmitter` emits a single `f32` numeric comparison (`validate_guard`), not full `ACTION` bodies or `Decimal` math.

**Planned Next (v1.x):**
- Publish `kl-engine` to PyPI for one-command `pip install kl-engine`.
- Optional compiled Rust/C codec core for higher wire throughput.
- Live stdio/HTTP MCP server wrapper around `KLAgentBridge` and `KLGateway`.
- Full lexer/parser supporting multi-argument actions and nested expressions.
- Compile-checking generated `.rs`, `.ts`, and `.go` schema stubs directly inside CI.

---

## Open Source & Contributing

`kl-engine` declares the **Apache-2.0** license in [pyproject.toml](pyproject.toml) *(note: [LICENSE](LICENSE) currently contains an older v9.1 stress-test note instead of the Apache 2.0 license text—replace [LICENSE](LICENSE) with the standard Apache 2.0 text before tagging `v1.0.0`)*.

Before opening a pull request, install dev tools (`pip install -e ".[dev]"`) and ensure both checks pass:
```bash
python -m ruff check .
python -m pytest -v
```
