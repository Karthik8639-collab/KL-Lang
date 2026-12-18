# KL-Lang (`kl-engine` v1.0.0)

[![CI](https://github.com/Karthik8639-collab/KL-Lang/actions/workflows/ci.yml/badge.svg)](https://github.com/Karthik8639-collab/KL-Lang/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)

**KL (`.kl`)** is a zero-dependency Python Interface Definition Language (IDL), 8-byte aligned tagged VTable wire codec (`.klb`), fixed-point `KLDecimal` runtime, and AST-sandboxed action evaluator for constraining AI agent tool calls (OpenAI Function Calling, Anthropic MCP, and LangChain wrappers).

---

## Key Capabilities

1. **AST-Validated Action Sandbox (`KLCapabilitySandbox`):** Parses and interprets `GUARD`, `LET`, and `RETURN` expressions directly via Python's `ast` module with node/depth budgets (`<= 200` nodes, `<= 15` depth), bounded exponentiation (`<= 16`), bounded multiplication (`< 100`), and blocked dunder/attribute/import access—with zero raw `eval()` in `KLActionRunner`.
2. **Fixed-Point `KLDecimal` Scalar:** 64-bit signed mantissa + 8-bit scale factor backed by `decimal.Decimal` (`KLDecimal("0.1") + KLDecimal("0.2") == KLDecimal("0.3")`).
3. **Tagged VTable Binary Frame (`.klb`) with SHA-256 Schema Seal:** Encodes `@1`, `@2` tagged fields at 8-byte aligned offsets, embeds a 32-byte SHA-256 schema hash in the frame header, supports forward/backward schema evolution, and verifies `expected_seal` on decode (`KLCodec.read_field_by_tag` / `KLCodec.verify_seal`).
4. **Multi-Target Export & Micro-WASM Guard:** Emits Python dataclasses, Rust `serde` structs, TypeScript interfaces, Go structs, OpenAI tool JSON, Anthropic MCP tool JSON, and a W3C-valid 62-byte WebAssembly `validate_guard(f32) -> i32` module (`KLWasmEmitter`).

---

## Repository Structure

| Path | Role |
|---|---|
| `kl/engine.py` | `KLDecimal`, `KLSandboxValidator`, `KLCapabilitySandbox`, `KLCodec`, `KLCompiler`, `KLWasmEmitter`, `KLActionRunner` |
| `kl/agent_bridge.py` | OpenAI Function Calling & Anthropic MCP schema exporters + guarded execution |
| `kl/gateway.py` | JSON ↔ `.klb` binary transcoder with SHA-256 seal verification |
| `kl/frameworks.py` | `KLLangChainTool` and `KLOpenAIAdapter` wrappers |
| `kl/cli.py` | CLI entry point (`kl build <file.kl>`, `kl test`) |
| `examples/` | `.kl` contracts (`01_ai_guard.kl`–`04_iot_settlement.kl`) and `06_ai_agent_mcp_demo.py` |
| `tests/test_kl_core.py` | `pytest` unit, security-escape, seal-tamper, and collection-alignment tests |
| `benchmarks/run_bench.py` | Reproducible throughput, memory, and deterministic fuzzing script |

---

## Quickstart

### 1. Install (Zero Third-Party Runtime Dependencies)
```bash
git clone https://github.com/Karthik8639-collab/KL-Lang.git
cd KL-Lang
pip install -e .
```
For running tests and linting locally:
```bash
pip install -e ".[dev]"
```

### 2. Run Tests
```bash
pytest -v
python -m kl test
# Or using the installed console script (if Python's Scripts directory is on PATH):
kl test
```

> **Windows note:** If `kl` is not recognized after `pip install -e .`, either add Python's `Scripts` directory to `PATH` or run `python -m kl ...` (`python -m kl.cli ...`).

### 3. Compile a `.kl` Contract & Run the MCP Demo
```bash
python -m kl build examples/01_ai_guard.kl
python examples/06_ai_agent_mcp_demo.py
```

### 4. Python Library Usage
```python
from kl import KLCompiler, KLGateway

contract = """
SCHEMA TransferFundsRequest {
    @1 sender_account: String,
    @2 recipient_account: String,
    @3 amount: Decimal,
    @4 authorized_by_user: Bool
}

ACTION ExecuteTransfer(req: TransferFundsRequest) -> Result<Decimal, TransferError> {
    GUARD req.amount > 0.0d ELSE FAIL(InvalidAmount, "Amount must be positive");
    GUARD req.authorized_by_user == true ELSE FAIL(UserUnconfirmed, "Authorization required");
    LET fee = req.amount * 0.015d;
    RETURN req.amount - fee;
}
"""

parsed = KLCompiler.parse_kl_source(contract)
klb_bytes, result = KLGateway.process_json_action(parsed, {
    "sender_account": "usr_9918",
    "recipient_account": "usr_4021",
    "amount": "1000.00",
    "authorized_by_user": True,
})
print(len(klb_bytes), result)
```

---

## Reproducible Benchmark & Fuzz Results

Run locally with:
```bash
python benchmarks/run_bench.py
```

Measured output (`Python 3.14.7` on Windows AMD64):
```text
========================================================================
KL-Lang v1.0.0 Reproducible Benchmark & Fuzz Report
========================================================================
Environment   : Python 3.14.7 on Windows (AMD64)
Wire Size     : .klb = 137 bytes (incl. 32B SHA-256 seal) | compact JSON = 85 bytes
Decimal Check : KLDecimal('0.1') + KLDecimal('0.2') == KLDecimal('0.3') (exact)
Throughput    : 10,000 serialize+verify+execute cycles in 12.205s (819 ops/sec)
Peak Python   : 0.037 MB (tracemalloc traced peak)
Fuzz (seed=42): 5,000/5,000 controlled | 0 unhandled exceptions
========================================================================
```

**Why these numbers look like this:**
* **Wire Size (`137B` `.klb` vs `85B` JSON):** Every `.klb` packet carries a fixed 8-byte frame prefix + 44-byte header (including the 32-byte SHA-256 schema seal) + 8 bytes per VTable slot. On a small 4-field payload, that fixed integrity/offset framing makes `.klb` larger than compact JSON; the tradeoff is $O(1)$ tag-offset lookup and tamper-evident schema sealing rather than minimum byte size on tiny records.
* **Throughput (`819 ops/sec`):** Each benchmark iteration executes a full end-to-end cycle in pure Python—serializing `.klb`, verifying the 32-byte SHA-256 seal, decoding the field, re-parsing the action expression AST, validating node/depth/compute caps, and interpreting the AST nodes (`tracemalloc` active)—prioritizing sandbox safety and zero C-extensions over raw data-plane throughput.

---

## Limitations

* **Regex-Based `.kl` Parser:** `KLCompiler.parse_kl_source()` parses a single `SCHEMA` + single-parameter `ACTION` per file using regular expressions rather than a full lexer/grammar. Multi-parameter actions or nested blocks are not fully supported.
* **Pure-Python Execution Throughput:** Because `KLActionRunner` parses and AST-interprets expressions per call in pure Python, full serialize+verify+execute throughput is ~819 ops/sec on a single CPU thread (suited for control-plane tool validation, not high-frequency C/Rust data planes).
* **Binary Frame Header Overhead on Small Payloads:** Every `.klb` packet carries an 8-byte frame prefix + 44-byte header (including the 32-byte SHA-256 schema seal) + 8 bytes per VTable slot. For small 4-field payloads (`137 bytes`), `.klb` is larger than compact JSON (`85 bytes`).
* **Single-Threshold WASM Emitter:** `KLWasmEmitter.emit_guard_module()` emits a single `f32` threshold check (`validate_guard`) extracted from the first numeric `GUARD` comparison; it does not compile full `ACTION` bodies or string/decimal logic to WebAssembly.
* **Generated Target Types Only:** Code generation (`_schema.rs`, `_schema.ts`, `_schema.go`, `_schema.py`) emits data definitions (`struct`/`interface`/`dataclass`), not binary `.klb` codecs in Rust/TS/Go.

---

## License

Licensed under the [Apache License 2.0](LICENSE).
