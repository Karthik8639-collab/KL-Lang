"""KL Protocol Engine & AI Agent IDL."""

from .agent_bridge import KLAgentBridge
from .engine import (
    KLActionRunner,
    KLCapabilitySandbox,
    KLCodec,
    KLCompiler,
    KLDecimal,
    KLGuardError,
    KLSandboxValidator,
    KLWasmEmitter,
)
from .frameworks import KLLangChainTool, KLOpenAIAdapter
from .gateway import KLGateway

__version__ = "1.0.0"

__all__ = [
    "KLActionRunner",
    "KLAgentBridge",
    "KLCapabilitySandbox",
    "KLCodec",
    "KLCompiler",
    "KLDecimal",
    "KLGateway",
    "KLGuardError",
    "KLLangChainTool",
    "KLOpenAIAdapter",
    "KLSandboxValidator",
    "KLWasmEmitter",
    "__version__",
]
