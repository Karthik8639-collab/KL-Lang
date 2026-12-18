"""
KL Core Compiler & Execution Engine v10.5 (Industrial Protocol Engine & AI Agent IDL)
Tag-Based VTable Codec, Fixed-Point Decimal, Schema Evolution, Capability Sandbox & Action VM
"""
from __future__ import annotations

import ast
import copy
import decimal
import hashlib
import hmac
import operator
import re
import struct
from types import MappingProxyType


# ------------------------------------------------------------------------------
# 1. FIXED-POINT SCALAR & STRUCTURED EXCEPTIONS
# ------------------------------------------------------------------------------
class KLDecimal:
    """
    Fixed-point 64-bit mantissa + 8-bit scale factor scalar.
    Eliminates IEEE-754 floating point rounding drift for financial & billing logic.
    """
    def __init__(self, value=0, scale: int | None = None):
        if isinstance(value, KLDecimal):
            self.mantissa = value.mantissa
            self.scale = value.scale
        elif isinstance(value, (int, str, float, decimal.Decimal)):
            val_str = str(value).rstrip('dD').strip()
            d = decimal.Decimal(val_str)
            if scale is None:
                if '.' in val_str:
                    scale = len(val_str.split('.')[1])
                else:
                    scale = 0
            self.scale = min(max(scale, 0), 255)
            self.mantissa = int(d * (decimal.Decimal(10) ** self.scale))
        else:
            raise TypeError(f"Cannot initialize KLDecimal from type '{type(value).__name__}'")

    @classmethod
    def from_raw(cls, mantissa: int, scale: int):
        inst = cls.__new__(cls)
        inst.mantissa = mantissa
        inst.scale = scale
        return inst

    def to_decimal(self) -> decimal.Decimal:
        return decimal.Decimal(self.mantissa) / (decimal.Decimal(10) ** self.scale)

    def __float__(self):
        return float(self.to_decimal())

    def __int__(self):
        return int(self.to_decimal())

    def __str__(self):
        d = self.to_decimal()
        if self.scale > 0:
            return f"{d:.{self.scale}f}"
        return str(int(d))

    def __repr__(self):
        return f"KLDecimal('{self!s}')"

    def _oper_decimal(self, other):
        if isinstance(other, KLDecimal):
            return other.to_decimal(), other.scale
        d = decimal.Decimal(str(other).rstrip('dD'))
        s = len(str(other).split('.')[1]) if '.' in str(other) else 0
        return d, s

    def _fit_scale(self, res: decimal.Decimal, s1: int, s2: int) -> int:
        norm = res.normalize()
        exp = norm.as_tuple().exponent
        norm_scale = -exp if isinstance(exp, int) and exp < 0 else 0
        max_s = max(s1, s2)
        min_s = min(s1, s2)
        target_scale = max(norm_scale, min_s)
        return min(target_scale, max_s)

    def __add__(self, other):
        other_d, other_s = self._oper_decimal(other)
        res = self.to_decimal() + other_d
        return KLDecimal(res, scale=self._fit_scale(res, self.scale, other_s))

    def __radd__(self, other):
        return self.__add__(other)

    def __sub__(self, other):
        other_d, other_s = self._oper_decimal(other)
        res = self.to_decimal() - other_d
        return KLDecimal(res, scale=self._fit_scale(res, self.scale, other_s))

    def __rsub__(self, other):
        other_d, other_s = self._oper_decimal(other)
        res = other_d - self.to_decimal()
        return KLDecimal(res, scale=self._fit_scale(res, self.scale, other_s))

    def __mul__(self, other):
        other_d, other_s = self._oper_decimal(other)
        res = self.to_decimal() * other_d
        return KLDecimal(res, scale=self._fit_scale(res, self.scale, other_s))

    def __rmul__(self, other):
        return self.__mul__(other)

    def __truediv__(self, other):
        other_d, other_s = self._oper_decimal(other)
        res = self.to_decimal() / other_d
        return KLDecimal(res, scale=self._fit_scale(res, self.scale, other_s))

    def __rtruediv__(self, other):
        other_d, other_s = self._oper_decimal(other)
        res = other_d / self.to_decimal()
        return KLDecimal(res, scale=self._fit_scale(res, self.scale, other_s))

    def __eq__(self, other):
        if other is None: return False
        try:
            other_d, _ = self._oper_decimal(other)
            return self.to_decimal() == other_d
        except (ValueError, TypeError, decimal.InvalidOperation):
            return False

    def __lt__(self, other):
        other_d, _ = self._oper_decimal(other)
        return self.to_decimal() < other_d

    def __le__(self, other):
        other_d, _ = self._oper_decimal(other)
        return self.to_decimal() <= other_d

    def __gt__(self, other):
        other_d, _ = self._oper_decimal(other)
        return self.to_decimal() > other_d

    def __ge__(self, other):
        other_d, _ = self._oper_decimal(other)
        return self.to_decimal() >= other_d


class KLGuardError(PermissionError):
    """Structured machine-readable exception raised when a GUARD condition is tripped."""
    def __init__(self, error_code: str, message: str):
        self.error_code = error_code
        self.message = message
        super().__init__(f"[{error_code}] {message}")


# ------------------------------------------------------------------------------
# 2. FULLY ISOLATED CAPABILITY SANDBOX (Anti-DoS Protection)
# ------------------------------------------------------------------------------
class KLSandboxValidator(ast.NodeVisitor):
    DISALLOWED_NODES = (
        ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal,
        ast.While, ast.For, ast.AsyncFunctionDef, ast.AsyncFor, ast.AsyncWith,
        ast.Yield, ast.YieldFrom, ast.Lambda, ast.ClassDef,
        ast.Delete, ast.With, ast.ListComp, ast.SetComp,
        ast.DictComp, ast.GeneratorExp, ast.NamedExpr, ast.Await,
        ast.Starred, ast.JoinedStr, ast.FormattedValue,
    )
    BLOCKED_ATTRS = frozenset({
        "clear", "update", "pop", "popitem", "setdefault",
        "mro", "gi_frame", "cr_frame", "ag_frame", "f_globals",
        "f_locals", "f_builtins", "func_globals", "format", "format_map",
    })
    RESTRICTED_NAMES = frozenset({
        "__builtins__", "__import__", "eval", "exec", "open",
        "compile", "getattr", "setattr", "delattr", "globals",
        "locals", "vars", "dir", "breakpoint", "input",
    })
    ALLOWED_CALLS = frozenset({
        "abs", "round", "min", "max", "len",
        "int", "float", "str", "bool", "KLDecimal",
    })

    def __init__(self, max_nodes=200, max_depth=15, expr_only=False):
        self.node_count = 0
        self.max_nodes = max_nodes
        self.max_depth = max_depth
        self.current_depth = 0
        self.expr_only = expr_only

    def visit(self, node):
        self.node_count += 1
        if self.node_count > self.max_nodes:
            raise PermissionError("Resource Limit: AST complexity budget exceeded (>200 nodes)")

        self.current_depth += 1
        if self.current_depth > self.max_depth:
            raise PermissionError("Resource Limit: AST nesting depth exceeded (>15 levels)")

        if isinstance(node, self.DISALLOWED_NODES):
            raise PermissionError(f"Security Alert: Disallowed construct '{type(node).__name__}'")

        if isinstance(node, ast.Attribute) and (
            self.expr_only or node.attr.startswith("_") or node.attr in self.BLOCKED_ATTRS
        ):
            raise PermissionError(f"Security Alert: Blocked attribute access '{node.attr}'")

        if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store):
            raise PermissionError("Security Alert: Direct subscript mutation blocked")

        if isinstance(node, ast.Name) and node.id in self.RESTRICTED_NAMES:
            raise PermissionError(f"Security Alert: Restricted identifier '{node.id}'")

        if isinstance(node, ast.Call) and (
            not isinstance(node.func, ast.Name) or node.func.id not in self.ALLOWED_CALLS
        ):
            func_name = getattr(node.func, "id", type(node.func).__name__)
            raise PermissionError(f"Security Alert: Disallowed function call '{func_name}'")

        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Pow):
                for operand in (node.left, node.right):
                    if isinstance(operand, ast.BinOp) and isinstance(operand.op, ast.Pow):
                        raise PermissionError("Resource Limit: Nested exponentiation blocked")
                    if (
                        isinstance(operand, ast.Constant)
                        and isinstance(operand.value, (int, float))
                        and operand.value > 16
                    ):
                        raise PermissionError(
                            f"Resource Limit: Exponent constant ({operand.value}) exceeds safety cap (16)"
                        )
            elif isinstance(node.op, ast.Mult):
                for operand in (node.left, node.right):
                    if (
                        isinstance(operand, ast.Constant)
                        and isinstance(operand.value, (int, float))
                        and operand.value >= 100
                    ):
                        raise PermissionError(
                            f"Resource Limit: Multiplication constant ({operand.value}) exceeds safety cap"
                        )

        super().visit(node)
        self.current_depth -= 1


class KLCapabilitySandbox:
    SAFE_BUILTINS = MappingProxyType({
        "abs": abs, "round": round, "min": min, "max": max, "len": len,
        "int": int, "float": float, "str": str, "bool": bool
    })
    _BIN_OPS = MappingProxyType({
        ast.Add: operator.add,
        ast.Sub: operator.sub,
        ast.Mult: operator.mul,
        ast.Div: operator.truediv,
        ast.FloorDiv: operator.floordiv,
        ast.Mod: operator.mod,
        ast.Pow: operator.pow,
    })
    _UNARY_OPS = MappingProxyType({
        ast.UAdd: operator.pos,
        ast.USub: operator.neg,
        ast.Not: operator.not_,
    })
    _CMP_OPS = MappingProxyType({
        ast.Eq: operator.eq,
        ast.NotEq: operator.ne,
        ast.Lt: operator.lt,
        ast.LtE: operator.le,
        ast.Gt: operator.gt,
        ast.GtE: operator.ge,
        ast.In: lambda a, b: a in b,
        ast.NotIn: lambda a, b: a not in b,
        ast.Is: operator.is_,
        ast.IsNot: operator.is_not,
    })

    @classmethod
    def _eval_ast_node(cls, node, env: MappingProxyType):
        if isinstance(node, ast.Expression):
            return cls._eval_ast_node(node.body, env)
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            if node.id in env:
                return env[node.id]
            raise NameError(f"Undefined identifier '{node.id}'")
        if isinstance(node, ast.UnaryOp):
            op_fn = cls._UNARY_OPS.get(type(node.op))
            if op_fn is None:
                raise PermissionError(f"Disallowed unary operator '{type(node.op).__name__}'")
            return op_fn(cls._eval_ast_node(node.operand, env))
        if isinstance(node, ast.BinOp):
            op_fn = cls._BIN_OPS.get(type(node.op))
            if op_fn is None:
                raise PermissionError(f"Disallowed binary operator '{type(node.op).__name__}'")
            left_val = cls._eval_ast_node(node.left, env)
            right_val = cls._eval_ast_node(node.right, env)
            if isinstance(node.op, ast.Mult) and (
                (
                    isinstance(left_val, (str, bytes, list, tuple))
                    and isinstance(right_val, int)
                    and abs(right_val) >= 100
                )
                or (
                    isinstance(right_val, (str, bytes, list, tuple))
                    and isinstance(left_val, int)
                    and abs(left_val) >= 100
                )
            ):
                raise PermissionError("Resource Limit: Sequence repetition exceeds safety cap")
            return op_fn(left_val, right_val)
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                val = True
                for v in node.values:
                    val = cls._eval_ast_node(v, env)
                    if not val:
                        return val
                return val
            if isinstance(node.op, ast.Or):
                val = False
                for v in node.values:
                    val = cls._eval_ast_node(v, env)
                    if val:
                        return val
                return val
            raise PermissionError(f"Disallowed boolean operator '{type(node.op).__name__}'")
        if isinstance(node, ast.Compare):
            left = cls._eval_ast_node(node.left, env)
            for op_node, comp in zip(node.ops, node.comparators):
                op_fn = cls._CMP_OPS.get(type(op_node))
                if op_fn is None:
                    raise PermissionError(f"Disallowed comparison '{type(op_node).__name__}'")
                right = cls._eval_ast_node(comp, env)
                if not op_fn(left, right):
                    return False
                left = right
            return True
        if isinstance(node, ast.IfExp):
            cond = cls._eval_ast_node(node.test, env)
            branch = node.body if cond else node.orelse
            return cls._eval_ast_node(branch, env)
        if isinstance(node, ast.List):
            return [cls._eval_ast_node(e, env) for e in node.elts]
        if isinstance(node, ast.Tuple):
            return tuple(cls._eval_ast_node(e, env) for e in node.elts)
        if isinstance(node, ast.Dict):
            return {
                cls._eval_ast_node(k, env): cls._eval_ast_node(v, env)
                for k, v in zip(node.keys, node.values)
            }
        if isinstance(node, ast.Subscript):
            target = cls._eval_ast_node(node.value, env)
            if isinstance(node.slice, ast.Slice):
                lower = cls._eval_ast_node(node.slice.lower, env) if node.slice.lower is not None else None
                upper = cls._eval_ast_node(node.slice.upper, env) if node.slice.upper is not None else None
                step = cls._eval_ast_node(node.slice.step, env) if node.slice.step is not None else None
                return target[slice(lower, upper, step)]
            idx = cls._eval_ast_node(node.slice, env)
            return target[idx]
        if isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name) or node.func.id not in KLSandboxValidator.ALLOWED_CALLS:
                raise PermissionError("Security Alert: Disallowed function call")
            fn = env[node.func.id]
            args = [cls._eval_ast_node(a, env) for a in node.args]
            kwargs = {kw.arg: cls._eval_ast_node(kw.value, env) for kw in node.keywords if kw.arg is not None}
            return fn(*args, **kwargs)
        raise PermissionError(f"Security Alert: Unsupported AST node '{type(node).__name__}'")

    @classmethod
    def eval_expr(cls, expr_str: str, scope: dict):
        """Parses, AST-validates, and interprets a single KL expression with zero raw eval()."""
        try:
            tree = ast.parse(expr_str, mode="eval")
        except Exception as e:  # noqa: BLE001
            raise SyntaxError(f"Sandbox expression parse error: {e!s}")

        validator = KLSandboxValidator(expr_only=True)
        validator.visit(tree)

        env_dict = dict(scope)
        env_dict.update(cls.SAFE_BUILTINS)
        env_dict.update({"KLDecimal": KLDecimal, "True": True, "False": False, "None": None})
        return cls._eval_ast_node(tree, MappingProxyType(env_dict))

    @classmethod
    def execute(cls, code_str: str, context: dict):
        try:
            tree = ast.parse(code_str)
        except Exception as e:  # noqa: BLE001
            raise SyntaxError(f"Sandbox parse error: {e!s}")

        validator = KLSandboxValidator()
        validator.visit(tree)

        immutable_ctx = MappingProxyType(copy.deepcopy(context))
        isolated_scope = {"context": immutable_ctx, "result": None}

        exec(  # noqa: S102
            compile(tree, "<kl_sandbox>", "exec"),
            {"__builtins__": cls.SAFE_BUILTINS},
            isolated_scope
        )
        return isolated_scope.get("result")


# ------------------------------------------------------------------------------
# 3. TAG-BASED VTABLE CODEC & Cryptographic 32-Byte Schema Seal
# ------------------------------------------------------------------------------
class KLCodec:
    MAGIC = b"KL\x08"
    VERSION = 0x02  # v10.5 Format

    @classmethod
    def get_canonical_type(cls, type_name_or_val) -> str:
        """Normalizes type descriptors for canonical signature hashes."""
        if isinstance(type_name_or_val, str):
            t = type_name_or_val.strip()
            if t in ("str", "String"): return "String"
            if t in ("float", "Float"): return "Float"
            if t in ("int", "Int"): return "Int"
            if t in ("bool", "Bool"): return "Bool"
            if t in ("decimal", "Decimal"): return "Decimal"
            return t
        if isinstance(type_name_or_val, KLDecimal): return "Decimal"
        if isinstance(type_name_or_val, bool): return "Bool"
        if isinstance(type_name_or_val, int): return "Int"
        if isinstance(type_name_or_val, float): return "Float"
        if isinstance(type_name_or_val, str): return "String"
        if isinstance(type_name_or_val, list): return "List"
        if isinstance(type_name_or_val, dict): return "Map"
        return str(type(type_name_or_val).__name__)

    @classmethod
    def compute_schema_hash(cls, schema_name: str, fields_meta: list) -> bytes:
        sorted_fields = sorted(fields_meta, key=lambda x: x['tag'])
        sig_parts = [f"@{f['tag']}:{f['name']}:{cls.get_canonical_type(f['type'])}" for f in sorted_fields]
        sig_str = f"{schema_name}:" + ";".join(sig_parts)
        return hashlib.sha256(sig_str.encode('utf-8')).digest()

    @classmethod
    def pack_value(cls, val, ftype: str, body: bytearray, vtable_base: int):
        if val is None or (ftype.startswith("Optional") and val is None):
            return 0

        current_abs = vtable_base + len(body)
        align_pad = (8 - (current_abs % 8)) % 8
        body.extend(b"\x00" * align_pad)
        val_offset = vtable_base + len(body)

        if ftype in ("bool", "Bool"):
            body.append(1 if val else 0)
        elif ftype in ("int", "Int"):
            if not (-9223372036854775808 <= val <= 9223372036854775807):
                raise OverflowError(f"Integer '{val}' exceeds signed 64-bit bounds")
            body.extend(struct.pack("<q", val))
        elif ftype in ("float", "Float"):
            body.extend(struct.pack("<d", float(val)))
        elif ftype in ("decimal", "Decimal"):
            dec = KLDecimal(val)
            body.extend(struct.pack("<qB", dec.mantissa, dec.scale))
        elif ftype in ("str", "String"):
            enc = str(val).encode('utf-8')
            body.extend(struct.pack("<I", len(enc)) + enc)
        elif ftype.startswith("Optional<") and ftype.endswith(">"):
            inner_type = ftype[9:-1].strip()
            return cls.pack_value(val, inner_type, body, vtable_base)
        elif ftype.startswith("List<") and ftype.endswith(">"):
            elem_type = ftype[5:-1].strip()
            items = list(val)
            body.extend(struct.pack("<I", len(items)))
            for item in items:
                cls.pack_value(item, elem_type, body, vtable_base)
        elif ftype.startswith("Map<") and ftype.endswith(">"):
            inner = ftype[4:-1].strip()
            k_type, v_type = [p.strip() for p in inner.split(',', 1)]
            pairs = dict(val)
            body.extend(struct.pack("<I", len(pairs)))
            for k, v in pairs.items():
                cls.pack_value(k, k_type, body, vtable_base)
                cls.pack_value(v, v_type, body, vtable_base)
        else:
            enc = str(val).encode('utf-8')
            body.extend(struct.pack("<I", len(enc)) + enc)

        return val_offset

    @classmethod
    def serialize_frame(
        cls, schema_name: str, fields_data: dict, schema_meta: list | None = None
    ) -> bytes:
        if not re.match(r'^[A-Za-z_][A-Za-z0-9_]*$', schema_name):
            raise ValueError(f"Invalid schema identifier: '{schema_name}'")

        if schema_meta is None:
            sorted_keys = sorted(fields_data.keys())
            schema_meta = [{"tag": idx + 1, "name": k, "type": cls.get_canonical_type(fields_data[k])} for idx, k in enumerate(sorted_keys)]

        num_fields = len(schema_meta)
        if num_fields > 65535:
            raise ValueError("Schema exceeds maximum field limit (65,535)")

        schema_seal = cls.compute_schema_hash(schema_name, schema_meta)

        vtable_size = 44 + (num_fields * 8)
        body = bytearray()
        vtable_entries = []

        sorted_meta = sorted(schema_meta, key=lambda x: x['tag'])

        for field_def in sorted_meta:
            tag = field_def['tag']
            fname = field_def['name']
            ftype = field_def['type']
            val = fields_data.get(fname)

            if val is None and not ftype.startswith("Optional"):
                val_offset = 0
            else:
                val_offset = cls.pack_value(val, ftype, body, vtable_size)

            vtable_entries.append((tag, val_offset))

        core_payload = bytearray(cls.MAGIC)
        core_payload.append(cls.VERSION)
        core_payload.extend(schema_seal)
        core_payload.extend(struct.pack("<IH", vtable_size, num_fields))
        core_payload.extend(b"\x00\x00")

        for tag, off in vtable_entries:
            core_payload.extend(struct.pack("<HHI", tag, 0x0000, off))

        core_payload.extend(body)

        frame_prefix = struct.pack("!II", len(core_payload), 0x00000000)
        return frame_prefix + bytes(core_payload)

    @staticmethod
    def _align8(offset: int) -> int:
        return offset + ((8 - (offset % 8)) % 8)

    @classmethod
    def _unpack_value_with_end(cls, frame: bytes, field_offset: int, ftype: str, buf_len: int):
        if field_offset == 0 or field_offset >= buf_len:
            return None, field_offset

        try:
            if ftype in ("bool", "Bool"):
                if field_offset + 1 > buf_len:
                    raise ValueError("Bool field truncated")
                return (frame[field_offset] == 1), field_offset + 1
            elif ftype in ("int", "Int"):
                if field_offset + 8 > buf_len:
                    raise ValueError("Int field truncated")
                return struct.unpack("<q", frame[field_offset:field_offset+8])[0], field_offset + 8
            elif ftype in ("float", "Float"):
                if field_offset + 8 > buf_len:
                    raise ValueError("Float field truncated")
                return struct.unpack("<d", frame[field_offset:field_offset+8])[0], field_offset + 8
            elif ftype in ("decimal", "Decimal"):
                if field_offset + 9 > buf_len:
                    raise ValueError("Decimal field truncated")
                mantissa, scale = struct.unpack("<qB", frame[field_offset:field_offset+9])
                return KLDecimal.from_raw(mantissa, scale), field_offset + 9
            elif ftype in ("str", "String"):
                if field_offset + 4 > buf_len:
                    raise ValueError("String length header truncated")
                s_len = struct.unpack("<I", frame[field_offset:field_offset+4])[0]
                if field_offset + 4 + s_len > buf_len:
                    raise ValueError("String payload truncated")
                val = frame[field_offset+4:field_offset+4+s_len].decode('utf-8', errors='replace')
                return val, field_offset + 4 + s_len
            elif ftype.startswith("Optional<") and ftype.endswith(">"):
                inner_type = ftype[9:-1].strip()
                return cls._unpack_value_with_end(frame, field_offset, inner_type, buf_len)
            elif ftype.startswith("List<") and ftype.endswith(">"):
                elem_type = ftype[5:-1].strip()
                if field_offset + 4 > buf_len:
                    raise ValueError("List count header truncated")
                count = struct.unpack("<I", frame[field_offset:field_offset+4])[0]
                if count > (buf_len - field_offset):
                    raise ValueError("Corrupted List element count exceeds frame bounds")
                res = []
                curr = field_offset + 4
                for _ in range(count):
                    curr = cls._align8(curr)
                    if curr >= buf_len:
                        raise ValueError("Corrupted List element offset out of bounds")
                    item, curr = cls._unpack_value_with_end(frame, curr, elem_type, buf_len)
                    res.append(item)
                return res, curr
            elif ftype.startswith("Map<") and ftype.endswith(">"):
                inner = ftype[4:-1].strip()
                k_type, v_type = [p.strip() for p in inner.split(',', 1)]
                if field_offset + 4 > buf_len:
                    raise ValueError("Map count header truncated")
                count = struct.unpack("<I", frame[field_offset:field_offset+4])[0]
                if count > (buf_len - field_offset):
                    raise ValueError("Corrupted Map entry count exceeds frame bounds")
                res = {}
                curr = field_offset + 4
                for _ in range(count):
                    curr = cls._align8(curr)
                    if curr >= buf_len:
                        raise ValueError("Corrupted Map key offset out of bounds")
                    k, curr = cls._unpack_value_with_end(frame, curr, k_type, buf_len)
                    curr = cls._align8(curr)
                    if curr >= buf_len:
                        raise ValueError("Corrupted Map value offset out of bounds")
                    v, curr = cls._unpack_value_with_end(frame, curr, v_type, buf_len)
                    res[k] = v
                return res, curr

            if field_offset + 4 > buf_len:
                raise ValueError("Payload length header truncated")
            s_len = struct.unpack("<I", frame[field_offset:field_offset+4])[0]
            if field_offset + 4 + s_len > buf_len:
                raise ValueError("Payload bytes truncated")
            val = frame[field_offset+4:field_offset+4+s_len].decode('utf-8', errors='replace')
            return val, field_offset + 4 + s_len
        except (struct.error, IndexError) as e:
            raise ValueError(f"Corrupted field payload truncation: {e!s}")

    @classmethod
    def unpack_value(cls, frame: bytes, field_offset: int, ftype: str, buf_len: int):
        val, _ = cls._unpack_value_with_end(frame, field_offset, ftype, buf_len)
        return val

    @classmethod
    def verify_seal(cls, framed_bytes: bytes, expected_seal: bytes) -> bool:
        """Checks whether a framed .klb packet matches the expected 32-byte SHA-256 schema seal."""
        if not isinstance(framed_bytes, (bytes, bytearray)) or len(framed_bytes) < 52:
            return False
        frame = framed_bytes[8:]
        if frame[:3] != cls.MAGIC or frame[3] != cls.VERSION:
            return False
        expected_bytes = bytes.fromhex(expected_seal) if isinstance(expected_seal, str) else bytes(expected_seal)
        if len(expected_bytes) != 32:
            return False
        return hmac.compare_digest(frame[4:36], expected_bytes)

    @classmethod
    def read_field_by_tag(
        cls,
        framed_bytes: bytes,
        target_tag: int,
        field_type: str = "String",
        expected_seal: bytes | None = None,
    ):
        try:
            if not isinstance(framed_bytes, (bytes, bytearray)) or len(framed_bytes) < 52:
                raise ValueError("Corrupt framed packet: Header underflow")

            frame_len = struct.unpack("!I", framed_bytes[:4])[0]
            frame = framed_bytes[8:]
            if len(frame) != frame_len or len(frame) < 44:
                raise ValueError("Packet fragmentation fault: Byte length mismatch")

            if frame[:3] != cls.MAGIC:
                raise ValueError("Corrupt framed packet: Invalid KL magic header")
            if frame[3] != cls.VERSION:
                raise ValueError(f"Unsupported KL frame version: {frame[3]}")

            if expected_seal is not None:
                expected_bytes = bytes.fromhex(expected_seal) if isinstance(expected_seal, str) else bytes(expected_seal)
                if len(expected_bytes) != 32 or not hmac.compare_digest(frame[4:36], expected_bytes):
                    raise ValueError("Schema seal verification failed: SHA-256 mismatch")

            vtable_size, num_fields = struct.unpack("<IH", frame[36:42])
            if vtable_size < 44 or vtable_size > len(frame) or (44 + num_fields * 8) > vtable_size:
                raise ValueError("Corrupt framed packet: Invalid VTable bounds")

            tag_map = {}
            for i in range(num_fields):
                entry_pos = 44 + (i * 8)
                tag, _pad, off = struct.unpack("<HHI", frame[entry_pos:entry_pos+8])
                tag_map[tag] = off

            if target_tag in tag_map:
                val_off = tag_map[target_tag]
                return cls.unpack_value(frame, val_off, field_type, len(frame))

            if field_type.startswith("Optional"):
                return None

            return None
        except (struct.error, IndexError) as e:
            raise ValueError(f"Corrupt framed packet: Binary payload truncation or alignment error ({e!s})")


# ------------------------------------------------------------------------------
# 4. FULL STATEMENT PARSER & AST COMPILER
# ------------------------------------------------------------------------------
class KLCompiler:
    VALID_TYPES = frozenset({"String", "Float", "Int", "Bool", "Decimal", "Optional", "List", "Map"})

    @classmethod
    def split_field_tokens(cls, fields_str: str) -> list:
        tokens = []
        cur = []
        depth = 0
        for char in fields_str:
            if char in ('<', '('):
                depth += 1
                cur.append(char)
            elif char in ('>', ')'):
                depth -= 1
                cur.append(char)
            elif char in (',', ';', '\n') and depth == 0:
                t = "".join(cur).strip()
                if t:
                    tokens.append(t)
                cur = []
            else:
                cur.append(char)
        if cur:
            t = "".join(cur).strip()
            if t:
                tokens.append(t)
        return tokens

    @classmethod
    def split_statements(cls, code: str) -> list:
        stmts = []
        cur = []
        depth = 0
        in_quote = False
        quote_char = ''

        for char in code:
            if in_quote:
                cur.append(char)
                if char == quote_char:
                    in_quote = False
            else:
                if char in ('"', "'"):
                    in_quote = True
                    quote_char = char
                    cur.append(char)
                elif char in ('(', '{', '['):
                    depth += 1
                    cur.append(char)
                elif char in (')', '}', ']'):
                    depth -= 1
                    cur.append(char)
                elif char == ';' and depth == 0:
                    stmt = "".join(cur).strip()
                    if stmt:
                        stmts.append(stmt)
                    cur = []
                else:
                    cur.append(char)
        if cur:
            stmt = "".join(cur).strip()
            if stmt:
                stmts.append(stmt)
        return stmts

    @classmethod
    def parse_kl_source(cls, kl_code: str) -> dict:
        kl_code = re.sub(r'//.*', '', kl_code)

        schema_match = re.search(r'SCHEMA\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]*)\}', kl_code, re.DOTALL)
        if not schema_match:
            raise SyntaxError("Compilation Error: Missing valid 'SCHEMA <Identifier> { ... }' declaration")

        schema_name = schema_match.group(1).strip()
        fields_raw = schema_match.group(2).strip()

        fields_map = {}
        schema_meta = []
        tokens = cls.split_field_tokens(fields_raw)

        auto_tag = 1
        for token in tokens:
            if not token: continue
            tag_match = re.match(r'^@(\d+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+)$', token)
            if tag_match:
                tag = int(tag_match.group(1))
                fname = tag_match.group(2).strip()
                ftype = tag_match.group(3).strip()
            else:
                untagged_match = re.match(r'^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+)$', token)
                if untagged_match:
                    tag = auto_tag
                    fname = untagged_match.group(1).strip()
                    ftype = untagged_match.group(2).strip()
                else:
                    raise SyntaxError(f"Malformed schema field definition: '{token}'")

            fields_map[fname] = ftype
            schema_meta.append({"tag": tag, "name": fname, "type": ftype})
            auto_tag = max(auto_tag, tag + 1)

        schema_seal = KLCodec.compute_schema_hash(schema_name, schema_meta)

        action_match = re.search(r'ACTION\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*->\s*(.+?)\s*\{([^}]*)\}', kl_code, re.DOTALL)

        action_name = None
        param_name = None
        param_type = None
        return_type = None
        statements = []
        guard_rule = {"threshold": 0.85, "op": "<="}

        if action_match:
            action_name = action_match.group(1).strip()
            param_name = action_match.group(2).strip()
            param_type = action_match.group(3).strip()
            return_type = action_match.group(4).strip()
            body_raw = action_match.group(5).strip()

            raw_stmts = cls.split_statements(body_raw)

            for stmt_str in raw_stmts:
                if stmt_str.startswith("GUARD"):
                    g_match = re.match(r'^GUARD\s+(.+?)(?:\s+ELSE\s+FAIL\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*["\'](.*?)["\']\s*\))?$', stmt_str)
                    if g_match:
                        expr = g_match.group(1).strip()
                        err_code = g_match.group(2) if g_match.group(2) else "GuardViolation"
                        err_msg = g_match.group(3) if g_match.group(3) else "Guard condition failed"

                        val_match = re.search(r'([<>=]+)\s*([0-9.]+)', expr)
                        if val_match:
                            guard_rule = {"op": val_match.group(1), "threshold": float(val_match.group(2))}

                        statements.append({
                            "type": "GUARD",
                            "expr": expr,
                            "error_code": err_code,
                            "error_msg": err_msg
                        })
                elif stmt_str.startswith("LET"):
                    l_match = re.match(r'^LET\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$', stmt_str)
                    if l_match:
                        statements.append({
                            "type": "LET",
                            "target": l_match.group(1).strip(),
                            "expr": l_match.group(2).strip()
                        })
                elif stmt_str.startswith("RETURN"):
                    r_match = re.match(r'^RETURN\s+(.+)$', stmt_str)
                    if r_match:
                        statements.append({
                            "type": "RETURN",
                            "expr": r_match.group(1).strip()
                        })

        action_ast = {
            "name": action_name,
            "param_name": param_name,
            "param_type": param_type,
            "return_type": return_type,
            "statements": statements
        }
        return {
            "schema_name": schema_name, "fields": fields_map, "schema_meta": schema_meta,
            "schema_seal": schema_seal, "action_name": action_name, "action": action_ast, "guard": guard_rule
        }

    @classmethod
    def _map_py_type(cls, t_str: str) -> str:
        t_str = t_str.strip()
        if t_str.startswith("Optional<") and t_str.endswith(">"):
            return f"Optional[{cls._map_py_type(t_str[9:-1])}]"
        if t_str.startswith("List<") and t_str.endswith(">"):
            return f"List[{cls._map_py_type(t_str[5:-1])}]"
        if t_str.startswith("Map<") and t_str.endswith(">"):
            inner = t_str[4:-1]
            k, v = [p.strip() for p in inner.split(',', 1)]
            return f"Dict[{cls._map_py_type(k)}, {cls._map_py_type(v)}]"
        py_type_map = {"String": "str", "Float": "float", "Int": "int", "Bool": "bool", "Decimal": "KLDecimal"}
        return py_type_map.get(t_str, t_str)

    @classmethod
    def _map_rust_type(cls, t_str: str) -> str:
        t_str = t_str.strip()
        if t_str.startswith("Optional<") and t_str.endswith(">"):
            return f"Option<{cls._map_rust_type(t_str[9:-1])}>"
        if t_str.startswith("List<") and t_str.endswith(">"):
            return f"Vec<{cls._map_rust_type(t_str[5:-1])}>"
        if t_str.startswith("Map<") and t_str.endswith(">"):
            inner = t_str[4:-1]
            k, v = [p.strip() for p in inner.split(',', 1)]
            return f"std::collections::HashMap<{cls._map_rust_type(k)}, {cls._map_rust_type(v)}>"
        rust_type_map = {"String": "String", "Float": "f64", "Int": "i64", "Bool": "bool", "Decimal": "rust_decimal::Decimal"}
        return rust_type_map.get(t_str, t_str)

    @classmethod
    def _map_ts_type(cls, t_str: str) -> str:
        t_str = t_str.strip()
        if t_str.startswith("Optional<") and t_str.endswith(">"):
            return f"{cls._map_ts_type(t_str[9:-1])} | null"
        if t_str.startswith("List<") and t_str.endswith(">"):
            return f"{cls._map_ts_type(t_str[5:-1])}[]"
        if t_str.startswith("Map<") and t_str.endswith(">"):
            inner = t_str[4:-1]
            k, v = [p.strip() for p in inner.split(',', 1)]
            return f"Record<{cls._map_ts_type(k)}, {cls._map_ts_type(v)}>"
        ts_type_map = {"String": "string", "Float": "number", "Int": "number", "Bool": "boolean", "Decimal": "string"}
        return ts_type_map.get(t_str, t_str)

    @classmethod
    def _map_go_type(cls, t_str: str) -> str:
        t_str = t_str.strip()
        if t_str.startswith("Optional<") and t_str.endswith(">"):
            return f"*{cls._map_go_type(t_str[9:-1])}"
        if t_str.startswith("List<") and t_str.endswith(">"):
            return f"[]{cls._map_go_type(t_str[5:-1])}"
        if t_str.startswith("Map<") and t_str.endswith(">"):
            inner = t_str[4:-1]
            k, v = [p.strip() for p in inner.split(',', 1)]
            return f"map[{cls._map_go_type(k)}]{cls._map_go_type(v)}"
        go_type_map = {"String": "string", "Float": "float64", "Int": "int64", "Bool": "bool", "Decimal": "string"}
        return go_type_map.get(t_str, t_str)

    @classmethod
    def transpile_targets(cls, parsed: dict):
        s_name = parsed["schema_name"]
        schema_meta = parsed.get("schema_meta", [])

        # 1. Python Target
        py_fields_list = []
        for f in schema_meta:
            fname = f["name"]
            ftype = f["type"]
            py_t = cls._map_py_type(ftype)
            py_fields_list.append(f"    {fname}: {py_t}")

        py_fields = "\n".join(py_fields_list)
        py_code = f"""# Auto-generated by KL Compiler v10.5 (Industrial Protocol Engine)
from dataclasses import dataclass
from typing import Optional, List, Dict
from kl.engine import KLDecimal

@dataclass
class {s_name}:
{py_fields}

    def __post_init__(self):
        pass
"""

        # 2. Rust Target
        rust_fields_list = []
        for f in schema_meta:
            fname = f["name"]
            ftype = f["type"]
            rs_t = cls._map_rust_type(ftype)
            rust_fields_list.append(f"    pub {fname}: {rs_t},")

        rust_fields = "\n".join(rust_fields_list)
        rust_code = f"// Auto-generated by KL Compiler v10.5 (Industrial Protocol Engine)\n#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]\npub struct {s_name} {{\n{rust_fields}\n}}\n"

        # 3. TypeScript Target
        ts_fields_list = []
        for f in schema_meta:
            fname = f["name"]
            ftype = f["type"]
            tag = f["tag"]
            ts_t = cls._map_ts_type(ftype)
            is_opt = ftype.startswith("Optional")
            opt_flag = "?" if is_opt else ""
            ts_fields_list.append(f"  /** Tag @{tag} */\n  {fname}{opt_flag}: {ts_t};")

        ts_fields = "\n".join(ts_fields_list)
        ts_code = f"/** Auto-generated by KL Compiler v10.5 (Industrial Protocol Engine) */\nexport interface {s_name} {{\n{ts_fields}\n}}\n"

        # 4. Go Target
        go_fields_list = []
        for f in schema_meta:
            fname = f["name"]
            go_fname = fname[0].upper() + fname[1:]
            ftype = f["type"]
            tag = f["tag"]
            go_t = cls._map_go_type(ftype)
            go_fields_list.append(f"\t{go_fname} {go_t} `json:\"{fname}\" kl:\"@{tag}\"`")

        go_fields = "\n".join(go_fields_list)
        go_code = f"// Auto-generated by KL Compiler v10.5 (Industrial Protocol Engine)\npackage schema\n\ntype {s_name} struct {{\n{go_fields}\n}}\n"

        return py_code, rust_code, ts_code, go_code


# ------------------------------------------------------------------------------
# 5. W3C WEBASSEMBLY MICRO-EMITTER
# ------------------------------------------------------------------------------
class KLWasmEmitter:
    OP_MAP = MappingProxyType({"<": 0x5D, "<=": 0x5F, ">": 0x5E, ">=": 0x60, "==": 0x5B, "!=": 0x5C})

    @classmethod
    def emit_guard_module(cls, threshold: float, op: str = "<") -> bytes:
        WASM_MAGIC = b"\x00asm\x01\x00\x00\x00"

        type_sec = bytearray([0x01, 0x06, 0x01, 0x60, 0x01, 0x7D, 0x01, 0x7F])
        func_sec = bytearray([0x03, 0x02, 0x01, 0x00])
        exp_name = b"validate_guard"
        exp_sec = bytearray([0x07, len(exp_name) + 4, 0x01, len(exp_name)]) + exp_name + bytearray([0x00, 0x00])

        opcode = cls.OP_MAP.get(op, 0x5D)
        func_body = bytearray([
            0x00,
            0x20, 0x00,
            0x43
        ])
        func_body.extend(struct.pack("<f", float(threshold)))
        func_body.extend([
            opcode,
            0x04, 0x7F,
            0x41, 0x01,
            0x05,
            0x41, 0x00,
            0x0B,
            0x0B
        ])

        code_sec_payload = bytearray([0x01, len(func_body)]) + func_body
        code_sec = bytearray([0x0A, len(code_sec_payload)]) + code_sec_payload

        return WASM_MAGIC + type_sec + func_sec + exp_sec + code_sec


# ------------------------------------------------------------------------------
# 6. KL ACTION EXECUTION INTERPRETER & RUNTIME
# ------------------------------------------------------------------------------
class KLActionRunner:
    @classmethod
    def _evaluate_expr(cls, expr: str, scope: dict):
        """Safely evaluates a KL expression handling fixed-point decimals (0.0d), parameter prefixes, and booleans."""
        clean_expr = expr

        clean_expr = re.sub(r'\b(\d+(?:\.\d+)?)[dD]\b', r"KLDecimal('\1')", clean_expr)

        clean_expr = re.sub(r'\btrue\b', 'True', clean_expr)
        clean_expr = re.sub(r'\bfalse\b', 'False', clean_expr)
        clean_expr = re.sub(r'\bnull\b', 'None', clean_expr)

        struct_match = re.match(r'^([A-Z][A-Za-z0-9_]*)\s*\((.*)\)$', clean_expr, re.DOTALL)
        if struct_match and struct_match.group(1) not in KLSandboxValidator.ALLOWED_CALLS:
            s_name = struct_match.group(1)
            args_str = struct_match.group(2)
            parts = [p.strip() for p in args_str.split(',') if p.strip()]
            if parts and all('=' in p for p in parts):
                kwargs = {}
                for arg in parts:
                    k, v = [p.strip() for p in arg.split('=', 1)]
                    kwargs[k] = cls._evaluate_expr(v, scope)
                kwargs["__schema__"] = s_name
                return kwargs

        param_name = scope.get("__param_name__", "req")
        if param_name:
            clean_expr = re.sub(rf'\b{param_name}\.([A-Za-z_][A-Za-z0-9_]*)', r'\1', clean_expr)

        try:
            return KLCapabilitySandbox.eval_expr(clean_expr, scope)
        except PermissionError:
            raise
        except Exception as e:  # noqa: BLE001
            raise RuntimeError(f"Expression evaluation error on '{expr}' (normalized: '{clean_expr}'): {e}")

    @classmethod
    def execute_action(cls, parsed_ast: dict, input_payload: dict, tool_dispatcher=None):
        """
        Executes action statements sequentially: GUARDS -> LETS -> RETURN.
        Raises KLGuardError for tripped guard boundaries.
        """
        action = parsed_ast.get("action")
        if not action:
            raise ValueError("No action defined in parsed AST")

        param_name = action.get("param_name", "req")

        scope = copy.deepcopy(input_payload)
        scope[param_name] = copy.deepcopy(input_payload)
        scope["__param_name__"] = param_name

        for stmt in action["statements"]:
            stype = stmt["type"]

            if stype == "GUARD":
                condition_met = cls._evaluate_expr(stmt["expr"], scope)
                if not condition_met:
                    err_code = stmt.get("error_code", "GuardViolation")
                    err_msg = stmt.get("error_msg", "Guard boundary tripped")
                    raise KLGuardError(err_code, err_msg)

            elif stype == "LET":
                target = stmt["target"]
                expr = stmt["expr"]
                if "EXEC " in expr:
                    tool_call = re.search(r'EXEC\s+([A-Za-z_][A-Za-z0-9_]*)\(([^)]*)\)', expr)
                    if tool_call and tool_dispatcher:
                        t_name = tool_call.group(1)
                        t_arg = tool_call.group(2).strip()
                        scope[target] = tool_dispatcher(t_name, scope.get(t_arg))
                    else:
                        scope[target] = True
                else:
                    scope[target] = cls._evaluate_expr(expr, scope)

            elif stype == "RETURN":
                return cls._evaluate_expr(stmt["expr"], scope)

        return None
