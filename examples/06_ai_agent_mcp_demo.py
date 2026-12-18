#!/usr/bin/env python3
"""
KL v1.0.0 Protocol Demo: End-to-End AI Agent Tool Calling & Anthropic MCP Adapter
Demonstrates parsing a KL contract, exporting OpenAI & Anthropic MCP tool definitions,
receiving a simulated LLM tool invocation, validating sandboxed GUARDS, and packing binary .klb frames.
"""
import json
import os
import sys

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding='utf-8')
        sys.stderr.reconfigure(encoding='utf-8')
    except AttributeError:
        pass

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from kl.agent_bridge import KLAgentBridge
from kl.engine import KLCompiler
from kl.gateway import KLGateway


def main():
    print("==================================================================")
    print("   KL v1.0.0 AI AGENT & MODEL CONTEXT PROTOCOL (MCP) INTEGRATION   ")
    print("==================================================================")

    # 1. Define KL Protocol Contract for AI Agent Financial Tool
    kl_contract = """
    SCHEMA TransferFundsRequest {
        @1 sender_account: String,
        @2 recipient_account: String,
        @3 amount: Decimal,
        @4 currency: String,
        @5 authorized_by_user: Bool
    }

    ACTION ExecuteTransfer(req: TransferFundsRequest) -> Result<Decimal, TransferError> {
        GUARD req.amount > 0.0d ELSE FAIL(InvalidAmount, "Transfer amount must be strictly positive");
        GUARD req.authorized_by_user == true ELSE FAIL(UserUnconfirmed, "User authorization signature required");
        GUARD req.currency == "USD" ELSE FAIL(UnsupportedCurrency, "Only USD settlement allowed");
        LET fee = req.amount * 0.015d;
        LET net_amount = req.amount - fee;
        RETURN net_amount;
    }
    """

    print("\n[1] PARSING KL CONTRACT SCHEMA & ACTION AST...")
    parsed_ast = KLCompiler.parse_kl_source(kl_contract)
    print(f"[OK] Schema Identifier : '{parsed_ast['schema_name']}'")
    print(f"[OK] Action Identifier : '{parsed_ast['action_name']}'")
    print(f"[OK] Cryptographic Seal: {parsed_ast['schema_seal'].hex()[:16]}... (SHA-256)")

    # 2. Export OpenAI Function Schema & Anthropic MCP Tool Schema
    print("\n[2] EXPORTING AI AGENT TOOL DEFINITIONS...")
    openai_func = KLAgentBridge.export_openai_function_schema(parsed_ast)
    mcp_tool = KLAgentBridge.export_mcp_tool_definition(parsed_ast)

    print(f"OpenAI Tool Name: {openai_func['function']['name']}")
    print("--- Anthropic MCP Tool Definition (JSON) ---")
    print(json.dumps(mcp_tool, indent=2))

    # 3. Simulate Successful LLM Tool Invocation
    print("\n[3] SIMULATING VALID LLM TOOL INVOCATION...")
    valid_llm_json = {
        "sender_account": "usr_9918",
        "recipient_account": "usr_4021",
        "amount": "1000.00",
        "currency": "USD",
        "authorized_by_user": True
    }
    print(f"Input LLM Tool Payload: {valid_llm_json}")

    # Process via Gateway Transcoder (JSON -> Binary .klb -> AST Sandbox -> Result)
    klb_bytes, gateway_res = KLGateway.process_json_action(parsed_ast, valid_llm_json)
    print(f"[OK] Binary VTable Frame Generated: {len(klb_bytes)} Bytes")
    print(f"[OK] Execution Result           : {gateway_res}")

    # 4. Simulate Malicious / Tripped Guard LLM Invocation (Unauthorized User)
    print("\n[4] SIMULATING TRIPPED GUARD BOUNDARY INVOCATION (Anti-Injection Safety)...")
    unauth_llm_json = {
        "sender_account": "usr_9918",
        "recipient_account": "usr_4021",
        "amount": "1000.00",
        "currency": "USD",
        "authorized_by_user": False  # Tripping GUARD req.authorized_by_user == true
    }
    print(f"Input LLM Tool Payload: {unauth_llm_json}")

    _, unauth_res = KLGateway.process_json_action(parsed_ast, unauth_llm_json)
    print(f"[OK] Security Interception Status : {unauth_res['status']}")
    print(f"[OK] Machine Error Code           : [{unauth_res['error_code']}] {unauth_res['message']}")

    print("\n==================================================================")
    print("VERDICT: KL v1.0.0 AI AGENT PROTOCOL ADAPTER OPERATIONAL")
    print("==================================================================")


if __name__ == '__main__':
    main()
