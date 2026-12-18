"""Comprehensive pytest suite for KL-Lang v1.0.0."""

import json
import shutil
from pathlib import Path

import pytest

from kl import (
    KLActionRunner,
    KLAgentBridge,
    KLCapabilitySandbox,
    KLCodec,
    KLCompiler,
    KLDecimal,
    KLGateway,
    KLGuardError,
    KLLangChainTool,
    KLOpenAIAdapter,
    KLWasmEmitter,
)
from kl.cli import run_build

SETTLEMENT_KL = """
SCHEMA SettlementTransaction {
    @1 account_id: String,
    @2 amount: Decimal,
    @3 fee_rate: Decimal,
    @4 authorized: Bool
}

ACTION ProcessSettlement(tx: SettlementTransaction) -> Result<Decimal, SettlementError> {
    GUARD tx.amount > 0.0d ELSE FAIL(InvalidAmount, "Settlement must be positive");
    GUARD tx.authorized == true ELSE FAIL(UnauthorizedOrigin, "Signature missing");
    LET fee = tx.amount * tx.fee_rate;
    LET net_settlement = tx.amount - fee;
    RETURN net_settlement;
}
"""


def test_decimal_fixed_point_precision():
    assert KLDecimal("0.1") + KLDecimal("0.2") == KLDecimal("0.3")
    d1 = KLDecimal("100.00")
    rate = KLDecimal("0.05")
    net = d1 - (d1 * rate)
    assert str(net) == "95.00"
    assert net == KLDecimal("95.00")


def test_tagged_vtable_out_of_order_and_evolution():
    v1_meta = [
        {"tag": 2, "name": "amount", "type": "Decimal"},
        {"tag": 1, "name": "account_id", "type": "String"},
        {"tag": 3, "name": "authorized", "type": "Bool"},
    ]
    data_v1 = {"account_id": "acc_777", "amount": KLDecimal("500.00"), "authorized": True}
    frame_v1 = KLCodec.serialize_frame("Settlement", data_v1, v1_meta)

    assert KLCodec.read_field_by_tag(frame_v1, 1, "String") == "acc_777"
    assert KLCodec.read_field_by_tag(frame_v1, 2, "Decimal") == KLDecimal("500.00")
    assert KLCodec.read_field_by_tag(frame_v1, 3, "Bool") is True

    # Forward compatibility: v1 reader skips unknown tag 4
    v2_meta = v1_meta + [{"tag": 4, "name": "v2_extra", "type": "String"}]
    data_v2 = {**data_v1, "v2_extra": "unknown_future_payload"}
    frame_v2 = KLCodec.serialize_frame("Settlement", data_v2, v2_meta)
    assert KLCodec.read_field_by_tag(frame_v2, 2, "Decimal") == KLDecimal("500.00")

    # Backward compatibility: missing optional tag 5 returns None
    assert KLCodec.read_field_by_tag(frame_v1, 5, "Optional<String>") is None


def test_sha256_seal_verification_and_tamper_rejection():
    meta = [
        {"tag": 1, "name": "account_id", "type": "String"},
        {"tag": 2, "name": "amount", "type": "Decimal"},
    ]
    expected_seal = KLCodec.compute_schema_hash("Settlement", meta)
    frame = KLCodec.serialize_frame(
        "Settlement", {"account_id": "acc_1", "amount": KLDecimal("42.50")}, meta
    )

    assert KLCodec.verify_seal(frame, expected_seal) is True
    assert KLCodec.read_field_by_tag(frame, 1, "String", expected_seal=expected_seal) == "acc_1"

    wrong_seal = b"\xff" * 32
    assert KLCodec.verify_seal(frame, wrong_seal) is False
    with pytest.raises(ValueError, match="Schema seal verification failed"):
        KLCodec.read_field_by_tag(frame, 1, "String", expected_seal=wrong_seal)

    # Flip one byte inside the embedded SHA-256 seal in the frame
    tampered = bytearray(frame)
    tampered[12] ^= 0x01
    with pytest.raises(ValueError, match="Schema seal verification failed"):
        KLCodec.read_field_by_tag(bytes(tampered), 1, "String", expected_seal=expected_seal)


@pytest.mark.parametrize(
    "corrupt_frame",
    [
        b"short",
        b"\x00\x00\x00\x2c\x00\x00\x00\x00" + b"BAD" + b"\x02" + b"\x00" * 40,
        b"\x00\x00\x00\x2c\x00\x00\x00\x00" + b"KL\x08\x99" + b"\x00" * 40,
    ],
)
def test_corrupt_header_rejection(corrupt_frame):
    with pytest.raises(ValueError):
        KLCodec.read_field_by_tag(corrupt_frame, 1, "String")


def test_truncated_string_and_corrupt_list_count_rejected():
    meta = [{"tag": 1, "name": "items", "type": "List<String>"}]
    frame = bytearray(KLCodec.serialize_frame("ListTest", {"items": ["alpha", "beta"]}, meta))
    # Truncate trailing bytes without updating frame length prefix
    with pytest.raises(ValueError):
        KLCodec.read_field_by_tag(bytes(frame[:-3]), 1, "List<String>")

    # Corrupt list count to 0xFFFFFFFF while keeping valid outer length
    # Header prefix (8) + core header (44) + 1 vtable entry (8) = 60, aligned to 64 -> offset 56 in frame
    corrupt = bytearray(frame)
    corrupt[8 + 56 : 8 + 60] = b"\xff\xff\xff\xff"
    with pytest.raises(ValueError):
        KLCodec.read_field_by_tag(bytes(corrupt), 1, "List<String>")


def test_list_and_map_alignment_roundtrips():
    meta = [
        {"tag": 1, "name": "ints", "type": "List<Int>"},
        {"tag": 2, "name": "decimals", "type": "List<Decimal>"},
        {"tag": 3, "name": "strings", "type": "List<String>"},
        {"tag": 4, "name": "bools", "type": "List<Bool>"},
        {"tag": 5, "name": "meta_map", "type": "Map<String, String>"},
        {"tag": 6, "name": "ledger", "type": "Map<String, Decimal>"},
        {"tag": 7, "name": "idx_map", "type": "Map<Int, String>"},
    ]
    payload = {
        "ints": [10, -20, 300],
        "decimals": [KLDecimal("1.25"), KLDecimal("99.95"), KLDecimal("0.005")],
        "strings": ["alpha", "beta-two", "gamma"],
        "bools": [True, False, True],
        "meta_map": {"env": "prod", "region": "us-east-1"},
        "ledger": {"alice": KLDecimal("150.25"), "bob": KLDecimal("0.75")},
        "idx_map": {1: "first", 42: "answer"},
    }
    seal = KLCodec.compute_schema_hash("CollectionTest", meta)
    frame = KLCodec.serialize_frame("CollectionTest", payload, meta)

    assert KLCodec.read_field_by_tag(frame, 1, "List<Int>", expected_seal=seal) == payload["ints"]
    assert (
        KLCodec.read_field_by_tag(frame, 2, "List<Decimal>", expected_seal=seal)
        == payload["decimals"]
    )
    assert (
        KLCodec.read_field_by_tag(frame, 3, "List<String>", expected_seal=seal)
        == payload["strings"]
    )
    assert KLCodec.read_field_by_tag(frame, 4, "List<Bool>", expected_seal=seal) == payload["bools"]
    assert (
        KLCodec.read_field_by_tag(frame, 5, "Map<String, String>", expected_seal=seal)
        == payload["meta_map"]
    )
    assert (
        KLCodec.read_field_by_tag(frame, 6, "Map<String, Decimal>", expected_seal=seal)
        == payload["ledger"]
    )
    assert (
        KLCodec.read_field_by_tag(frame, 7, "Map<Int, String>", expected_seal=seal)
        == payload["idx_map"]
    )


def test_sandbox_blocks_multiplier_bomb_and_ast_escapes():
    with pytest.raises(PermissionError):
        KLCapabilitySandbox.execute("x = (('a' * 500) * 500)", {})

    malicious_expressions = [
        "().__class__.__base__.__subclasses__()",
        "__import__('os').system('echo pwn')",
        "open('pyproject.toml').read()",
        "eval('1+1')",
        "getattr(tx, '__class__')",
        "2 ** 2 ** 4",
        "2 ** 64",
        "'a' * 500",
        "[x for x in [1, 2, 3]]",
        "'{0.__class__}'.format(1)",
    ]
    for expr in malicious_expressions:
        with pytest.raises(PermissionError):
            KLActionRunner._evaluate_expr(expr, {"tx": {"amount": 1}})


def test_eval_expr_blocks_dunder_and_attribute_escapes():
    escape_payloads = [
        "().__class__.__base__",
        "().__class__.__base__.__subclasses__()",
        "tx.__dict__",
        "'{0.__class__}'.format(1)",
        "getattr(tx, '__class__')",
    ]
    for expr in escape_payloads:
        with pytest.raises(PermissionError):
            KLCapabilitySandbox.eval_expr(expr, {"tx": {"amount": 1}})


def test_eval_expr_blocks_runaway_compute_and_memory_ops():
    runaway_payloads = [
        "9 ** 9999999",
        "2 ** 2 ** 4",
        "'a' * 100000000",
        "100000000 * 'a'",
        "'a' * (2 ** 16)",
        " + ".join(["1"] * 25),
    ]
    for expr in runaway_payloads:
        with pytest.raises(PermissionError):
            KLCapabilitySandbox.eval_expr(expr, {})


def test_malicious_kl_action_blocked_without_eval():
    malicious_kl = """
    SCHEMA Probe { @1 x: Int }
    ACTION Exploit(p: Probe) -> Int {
        LET out = ().__class__.__base__;
        RETURN out;
    }
    """
    parsed = KLCompiler.parse_kl_source(malicious_kl)
    with pytest.raises(PermissionError):
        KLActionRunner.execute_action(parsed, {"x": 1})


def test_action_vm_and_guard_errors():
    parsed = KLCompiler.parse_kl_source(SETTLEMENT_KL)
    res = KLActionRunner.execute_action(
        parsed,
        {
            "account_id": "acc_100",
            "amount": KLDecimal("100.00"),
            "fee_rate": KLDecimal("0.05"),
            "authorized": True,
        },
    )
    assert res == KLDecimal("95.00")

    with pytest.raises(KLGuardError) as exc_info:
        KLActionRunner.execute_action(
            parsed,
            {
                "account_id": "acc_100",
                "amount": KLDecimal("100.00"),
                "fee_rate": KLDecimal("0.05"),
                "authorized": False,
            },
        )
    assert exc_info.value.error_code == "UnauthorizedOrigin"


def test_wasm_emitter_transpilers_and_agent_bridges():
    wasm = KLWasmEmitter.emit_guard_module(0.85, "<=")
    assert wasm[:8] == b"\x00asm\x01\x00\x00\x00"
    assert wasm[9] == 0x06
    assert 0x0A in wasm

    parsed = KLCompiler.parse_kl_source(SETTLEMENT_KL)
    py, rs, ts, go = KLCompiler.transpile_targets(parsed)
    assert "class SettlementTransaction" in py
    assert "pub struct SettlementTransaction" in rs
    assert "export interface SettlementTransaction" in ts
    assert "type SettlementTransaction struct" in go

    oai = KLAgentBridge.export_openai_function_schema(parsed)
    mcp = KLAgentBridge.export_mcp_tool_definition(parsed)
    assert oai["function"]["name"] == "ProcessSettlement"
    assert mcp["name"] == "ProcessSettlement"

    raw_llm_json = {
        "account_id": "acc_100",
        "amount": "100.00",
        "fee_rate": "0.05",
        "authorized": True,
    }
    klb_bytes, gw_res = KLGateway.process_json_action(parsed, raw_llm_json)
    assert len(klb_bytes) > 52
    assert gw_res == {"status": "SUCCESS", "schema": "SettlementTransaction", "result": "95.00"}

    lc_tool = KLLangChainTool(SETTLEMENT_KL)
    assert lc_tool.name == "ProcessSettlement"
    assert lc_tool.run(**raw_llm_json)["result"] == "95.00"

    oai_adapter = KLOpenAIAdapter(SETTLEMENT_KL)
    assert oai_adapter.handle_tool_call(json.dumps(raw_llm_json))["result"] == "95.00"


def test_cli_build_generates_all_targets(tmp_path: Path):
    src = Path(__file__).resolve().parents[1] / "examples" / "01_ai_guard.kl"
    target = tmp_path / "01_ai_guard.kl"
    shutil.copyfile(src, target)

    run_build(str(target))

    expected_suffixes = [
        "_schema.py",
        "_schema.rs",
        "_schema.ts",
        "_schema.go",
        "_openai.json",
        "_mcp.json",
        ".klb",
        ".wasm",
    ]
    for suffix in expected_suffixes:
        out_file = tmp_path / f"01_ai_guard{suffix}"
        assert out_file.exists() and out_file.stat().st_size > 0
