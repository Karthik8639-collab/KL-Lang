# Changelog

All notable changes to `kl-engine` (`KL-Lang`) are documented in this file.

## [1.0.0] - 2026-12-18

### Security
- Replaced raw `eval()` in `KLActionRunner._evaluate_expr()` (`kl/engine.py`) with AST-validated interpretation via `KLCapabilitySandbox.eval_expr()`, blocking `__subclasses__()`, `__import__()`, `open()`, `getattr()`, comprehensions, and format-string escapes.
- Tightened `KLActionRunner` schema constructor matching to PascalCase `SchemaName(k=v, ...)` expressions.
- Enforced 32-byte SHA-256 `expected_seal` verification in `KLCodec.read_field_by_tag()`, added `KLCodec.verify_seal()`, and wired seal verification into `KLGateway.process_json_action()`.

### Fixed
- Fixed `List<T>` and `Map<K, V>` 8-byte alignment tracking in `KLCodec.unpack_value()` via `_align8` and `_unpack_value_with_end()` so packed collections decode accurately across `Bool`, `Int`, `Float`, `Decimal`, and `String`.
- Added strict header magic (`KL\x08`), version (`0x02`), VTable bounds, and payload truncation checks in `KLCodec` so corrupt frames raise `ValueError`.
- Fixed `KLLangChainTool.action_name` fallback when `action_name` is `None`.

### Changed & Removed
- Added `kl/__init__.py` exporting the public API.
- Unified packaging in `pyproject.toml` (`name = "kl-engine"`, `version = "1.0.0"`) and removed conflicting `setup.py`, phantom `package.json`, and hardcoded `web/playground.html`.
- Renamed `LICENCE` to `LICENSE` and added `.gitignore`.
- Replaced unverified documentation benchmarks with reproducible `benchmarks/run_bench.py` measurements and added an explicit `Limitations` section to `README.md`.

### Added
- `tests/test_kl_core.py` (`pytest` suite covering fixed-point math, VTable schema evolution, SHA-256 seal tamper rejection, `List`/`Map` roundtrips, AST sandbox escape blocking, WASM emission, and CLI build output).
- `benchmarks/run_bench.py` (deterministic throughput, memory, and 5,000-case fuzz suite).
- `examples/06_ai_agent_mcp_demo.py` (end-to-end Anthropic MCP & Gateway demo).
- `.github/workflows/ci.yml` (Ubuntu + Windows CI with `pytest`, `kl test`, benchmark smoke check, and Node.js V8 `.wasm` execution).
