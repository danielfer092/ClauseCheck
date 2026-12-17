"""Hardened Python AST, PEP 263 decoding, obfuscation, and HTTP Shadow AI inspector."""

from __future__ import annotations

import ast
import tokenize
from pathlib import Path
from typing import Final
from urllib.parse import urljoin, urlsplit, urlunsplit

from domain.entities.prefilter import (
    DocstringEntry,
    DynamicImportCall,
    ExtractedImport,
    HttpEndpointCall,
    ScanWarning,
    ScanWarningCode,
    SdkCallPattern,
)
from domain.services.prefilter_evaluator import match_http_ai_endpoint

MAX_ALIAS_PASSES: Final[int] = 32
_MAX_FOLD_DEPTH: Final[int] = 6
_MAX_FOLD_STR_LEN: Final[int] = 2_048

_DYNAMIC_ATTR_TARGETS: Final[frozenset[str]] = frozenset(
    {"__import__", "import_module", "exec", "eval"}
)
_HTTP_METHODS: Final[frozenset[str]] = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}
)
_HTTP_MODULE_METHODS: Final[dict[str, frozenset[str]]] = {
    "httpx": _HTTP_METHODS,
    "requests": _HTTP_METHODS - {"stream"},
    "urllib.request": frozenset({"urlopen", "Request"}),
}
_HTTP_CLIENT_CONSTRUCTORS: Final[dict[str, str]] = {
    "httpx.Client": "httpx",
    "httpx.AsyncClient": "httpx",
    "requests.Session": "requests",
    "aiohttp.ClientSession": "aiohttp",
}
_KNOWN_SDK_CALL_SYMBOLS: Final[frozenset[str]] = frozenset(
    {
        "OpenAI",
        "AsyncOpenAI",
        "Anthropic",
        "AsyncAnthropic",
        "Groq",
        "Mistral",
        "ChatOpenAI",
        "ChatAnthropic",
        "ChatGoogleGenerativeAI",
        "GoogleGenerativeAIEmbeddings",
        "DeepFace",
        "FaceAnalysis",
        "YOLO",
    }
)


def call_symbol_name(node: ast.expr) -> str | None:
    """Return dotted symbol name for simple Name/Attribute AST call expressions."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = call_symbol_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return None


def _eval_static_str(
    expr: ast.expr | None,
    const_strs: dict[str, str],
    *,
    depth: int = 0,
) -> str | None:
    if expr is None or depth > _MAX_FOLD_DEPTH:
        return None
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value if len(expr.value) <= _MAX_FOLD_STR_LEN else None
    if isinstance(expr, ast.Name):
        val = const_strs.get(expr.id)
        return val if val is not None and len(val) <= _MAX_FOLD_STR_LEN else None
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        left = _eval_static_str(expr.left, const_strs, depth=depth + 1)
        if left is None:
            return None
        right = _eval_static_str(expr.right, const_strs, depth=depth + 1)
        if right is None or len(left) + len(right) > _MAX_FOLD_STR_LEN:
            return None
        return left + right
    if isinstance(expr, ast.JoinedStr):
        parts: list[str] = []
        total_len = 0
        for value in expr.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                chunk = value.value
            elif isinstance(value, ast.FormattedValue) and value.format_spec is None:
                resolved = _eval_static_str(value.value, const_strs, depth=depth + 1)
                if resolved is None:
                    return None
                chunk = resolved
            else:
                return None
            total_len += len(chunk)
            if total_len > _MAX_FOLD_STR_LEN:
                return None
            parts.append(chunk)
        return "".join(parts)
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "join"
        and len(expr.args) == 1
        and not expr.keywords
        and isinstance(expr.args[0], (ast.List, ast.Tuple))
    ):
        sep = _eval_static_str(expr.func.value, const_strs, depth=depth + 1)
        if sep is None:
            return None
        elts = expr.args[0].elts
        if not elts:
            return ""
        total_len = len(sep) * (len(elts) - 1)
        if total_len > _MAX_FOLD_STR_LEN:
            return None
        items: list[str] = []
        for elt in elts:
            resolved = _eval_static_str(elt, const_strs, depth=depth + 1)
            if resolved is None:
                return None
            total_len += len(resolved)
            if total_len > _MAX_FOLD_STR_LEN:
                return None
            items.append(resolved)
        return sep.join(items)
    return None


def _sanitize_http_url(raw_url: str) -> tuple[str, str, str] | None:
    try:
        parts = urlsplit(raw_url.strip())
        scheme = parts.scheme.lower()
        if scheme not in {"http", "https"} or not parts.hostname:
            return None
        host = parts.hostname.lower()
        port = parts.port
    except ValueError:
        return None
    netloc = f"{host}:{port}" if port is not None else host
    path = parts.path or "/"
    sanitized = urlunsplit((scheme, netloc, path, "", ""))
    return host, path, sanitized


def _join_base_url(base_url: str, raw_url: str) -> str | None:
    stripped_raw = raw_url.strip()
    if not stripped_raw:
        return base_url
    try:
        raw_parts = urlsplit(stripped_raw)
        if raw_parts.scheme or raw_parts.netloc:
            return stripped_raw
        base_parts = urlsplit(base_url.strip())
        base_path = base_parts.path.rstrip("/")
        rel_path = raw_parts.path.lstrip("/")
        if base_path and rel_path:
            joined_path = f"{base_path}/{rel_path}"
        elif base_path:
            joined_path = base_path
        elif rel_path:
            joined_path = f"/{rel_path}"
        else:
            joined_path = "/"
        base_with_path = urlunsplit(
            (base_parts.scheme, base_parts.netloc, joined_path, raw_parts.query, raw_parts.fragment)
        )
        return urljoin(base_url, base_with_path)
    except ValueError:
        return None


def _extract_kw_str(
    call: ast.Call,
    kw_name: str,
    const_strs: dict[str, str],
) -> str | None:
    for kw in call.keywords:
        if kw.arg == kw_name:
            return _eval_static_str(kw.value, const_strs)
    return None


def _resolve_call_url_arg(
    call: ast.Call,
    method_name: str,
    const_strs: dict[str, str],
) -> str | None:
    kw_url = _extract_kw_str(call, "url", const_strs)
    if kw_url is not None:
        return kw_url
    url_idx = 1 if method_name in {"request", "stream"} else 0
    if len(call.args) > url_idx:
        return _eval_static_str(call.args[url_idx], const_strs)
    return None


def _resolve_http_constructor(
    call: ast.Call,
    http_module_aliases: dict[str, str],
    http_ctor_aliases: dict[str, str],
    const_strs: dict[str, str],
) -> tuple[str, str | None] | None:
    symbol = call_symbol_name(call.func)
    if not symbol:
        return None
    if symbol in http_ctor_aliases:
        lib = http_ctor_aliases[symbol]
        return lib, _extract_kw_str(call, "base_url", const_strs)
    for alias, mod_name in http_module_aliases.items():
        if symbol.startswith(f"{alias}."):
            canonical = f"{mod_name}.{symbol[len(alias) + 1 :]}"
            if canonical in _HTTP_CLIENT_CONSTRUCTORS:
                return _HTTP_CLIENT_CONSTRUCTORS[canonical], _extract_kw_str(
                    call, "base_url", const_strs
                )
    if symbol in _HTTP_CLIENT_CONSTRUCTORS:
        return _HTTP_CLIENT_CONSTRUCTORS[symbol], _extract_kw_str(call, "base_url", const_strs)
    return None


def _propagate_aliases_and_constants(
    tree: ast.Module,
    nodes: list[ast.AST],
) -> tuple[
    dict[str, str],
    set[str],
    set[str],
    set[str],
    set[str],
    set[str],
    dict[str, tuple[str, str]],
    dict[str, str],
    dict[str, str],
    dict[str, tuple[str, str | None]],
]:
    importlib_aliases: set[str] = {"importlib"}
    builtins_aliases: set[str] = {"builtins"}
    getattr_aliases: set[str] = {"getattr"}
    dynamic_fn_aliases: set[str] = set(_DYNAMIC_ATTR_TARGETS)
    dynamic_factory_fns: set[str] = set()
    const_strs: dict[str, str] = {}
    ambiguous_strs: set[str] = set()
    http_module_aliases: dict[str, str] = {
        "httpx": "httpx",
        "requests": "requests",
        "urllib.request": "urllib.request",
        "aiohttp": "aiohttp",
    }
    http_fn_aliases: dict[str, tuple[str, str]] = {}
    http_ctor_aliases: dict[str, str] = {}
    http_client_vars: dict[str, tuple[str, str | None]] = {}

    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name
                if alias.name == "importlib":
                    importlib_aliases.add(local_name)
                elif alias.name == "builtins":
                    builtins_aliases.add(local_name)
                elif alias.name in {"httpx", "requests", "urllib.request", "aiohttp"}:
                    http_module_aliases[local_name] = alias.name
                elif alias.name == "urllib":
                    http_module_aliases[f"{local_name}.request"] = "urllib.request"
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module == "importlib":
                for alias in node.names:
                    if alias.name == "import_module":
                        dynamic_fn_aliases.add(alias.asname or alias.name)
            elif node.module == "builtins":
                for alias in node.names:
                    local_name = alias.asname or alias.name
                    if alias.name in _DYNAMIC_ATTR_TARGETS:
                        dynamic_fn_aliases.add(local_name)
                    elif alias.name == "getattr":
                        getattr_aliases.add(local_name)
            elif node.module == "urllib":
                for alias in node.names:
                    if alias.name == "request":
                        http_module_aliases[alias.asname or alias.name] = "urllib.request"
            elif node.module == "urllib.request":
                for alias in node.names:
                    if alias.name in _HTTP_MODULE_METHODS["urllib.request"]:
                        http_fn_aliases[alias.asname or alias.name] = (
                            "urllib.request",
                            alias.name,
                        )
            elif node.module in {"httpx", "requests", "aiohttp"}:
                for alias in node.names:
                    local_name = alias.asname or alias.name
                    full_name = f"{node.module}.{alias.name}"
                    if full_name in _HTTP_CLIENT_CONSTRUCTORS:
                        http_ctor_aliases[local_name] = _HTTP_CLIENT_CONSTRUCTORS[full_name]
                    elif alias.name in _HTTP_MODULE_METHODS.get(node.module, frozenset()):
                        http_fn_aliases[local_name] = (node.module, alias.name)

    def _is_getattr_dynamic(expr: ast.expr | None) -> bool:
        if not isinstance(expr, ast.Call):
            return False
        sym = call_symbol_name(expr.func)
        if not sym or (
            sym not in getattr_aliases and sym not in {f"{b}.getattr" for b in builtins_aliases}
        ):
            return False
        if len(expr.args) < 2:
            return False
        attr_name = _eval_static_str(expr.args[1], const_strs)
        return attr_name in _DYNAMIC_ATTR_TARGETS

    def _is_dynamic_target(expr: ast.expr | None) -> bool:
        if expr is None:
            return False
        if _is_getattr_dynamic(expr):
            return True
        if isinstance(expr, ast.Call):
            inner_sym = call_symbol_name(expr.func)
            if inner_sym and inner_sym in dynamic_factory_fns:
                return True
        expr_symbol = call_symbol_name(expr)
        if not expr_symbol:
            return False
        if expr_symbol in dynamic_fn_aliases:
            return True
        if expr_symbol in {f"{name}.import_module" for name in importlib_aliases}:
            return True
        return expr_symbol in {
            f"{name}.{attr}" for name in builtins_aliases for attr in ("__import__", "exec", "eval")
        }

    def _record_const_binding(target_name: str, value: str) -> bool:
        if target_name in ambiguous_strs:
            return False
        if target_name in const_strs:
            if const_strs[target_name] != value:
                del const_strs[target_name]
                ambiguous_strs.add(target_name)
                return True
            return False
        const_strs[target_name] = value
        return True

    def _handle_assignment(target: ast.expr, value: ast.expr | None) -> bool:
        changed = False
        if not isinstance(target, ast.Name) or value is None:
            return False
        resolved_str = _eval_static_str(value, const_strs)
        if resolved_str is not None and _record_const_binding(target.id, resolved_str):
            changed = True
        expr_symbol = call_symbol_name(value)
        if expr_symbol:
            if expr_symbol in builtins_aliases and target.id not in builtins_aliases:
                builtins_aliases.add(target.id)
                changed = True
            if expr_symbol in importlib_aliases and target.id not in importlib_aliases:
                importlib_aliases.add(target.id)
                changed = True
            if (
                expr_symbol in getattr_aliases
                or expr_symbol in {f"{b}.getattr" for b in builtins_aliases}
            ) and target.id not in getattr_aliases:
                getattr_aliases.add(target.id)
                changed = True
            if expr_symbol in http_module_aliases:
                mapped_mod = http_module_aliases[expr_symbol]
                if http_module_aliases.get(target.id) != mapped_mod:
                    http_module_aliases[target.id] = mapped_mod
                    changed = True
            if expr_symbol in http_fn_aliases:
                fn_info = http_fn_aliases[expr_symbol]
                if http_fn_aliases.get(target.id) != fn_info:
                    http_fn_aliases[target.id] = fn_info
                    changed = True
            else:
                for http_alias, mod_name in http_module_aliases.items():
                    if expr_symbol.startswith(f"{http_alias}."):
                        method_name = expr_symbol[len(http_alias) + 1 :]
                        if method_name in _HTTP_MODULE_METHODS.get(mod_name, frozenset()):
                            fn_info = (mod_name, method_name)
                            if http_fn_aliases.get(target.id) != fn_info:
                                http_fn_aliases[target.id] = fn_info
                                changed = True
                        break
        if _is_dynamic_target(value) and target.id not in dynamic_fn_aliases:
            dynamic_fn_aliases.add(target.id)
            changed = True
        if isinstance(value, ast.Call):
            ctor = _resolve_http_constructor(
                value, http_module_aliases, http_ctor_aliases, const_strs
            )
            if ctor is not None and http_client_vars.get(target.id) != ctor:
                http_client_vars[target.id] = ctor
                changed = True
        return changed

    for _ in range(MAX_ALIAS_PASSES):
        added = False
        for node in nodes:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if _handle_assignment(target, node.value):
                        added = True
            elif isinstance(node, ast.AnnAssign):
                if _handle_assignment(node.target, node.value):
                    added = True
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None and _handle_assignment(
                        item.optional_vars, item.context_expr
                    ):
                        added = True
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name not in dynamic_factory_fns:
                    for stmt in ast.walk(node):
                        if isinstance(stmt, ast.Return) and _is_dynamic_target(stmt.value):
                            dynamic_factory_fns.add(node.name)
                            added = True
                            break
        if not added:
            break

    return (
        const_strs,
        importlib_aliases,
        builtins_aliases,
        getattr_aliases,
        dynamic_fn_aliases,
        dynamic_factory_fns,
        http_fn_aliases,
        http_module_aliases,
        http_ctor_aliases,
        http_client_vars,
    )


def inspect_python_file(
    file_path: Path,
    rel_path: str,
    imports: list[ExtractedImport],
    dynamic_imports: list[DynamicImportCall],
    sdk_calls: list[SdkCallPattern],
    http_endpoints: list[HttpEndpointCall],
    docstrings: list[DocstringEntry],
    warnings: list[ScanWarning],
) -> bool:
    """Safely read a .py file honoring PEP 263 cookies via tokenize.open() and inspect its AST."""
    try:
        with tokenize.open(file_path) as handle:
            source = handle.read()
    except (UnicodeDecodeError, LookupError, SyntaxError) as exc:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.DECODE_ERROR,
                source_file=rel_path,
                message=f"Python decode error: {exc}",
            )
        )
        return False
    except OSError as exc:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.DECODE_ERROR,
                source_file=rel_path,
                message=f"Failed to read file: {exc}",
            )
        )
        return False

    return inspect_python_source(
        source,
        rel_path,
        imports,
        dynamic_imports,
        sdk_calls,
        http_endpoints,
        docstrings,
        warnings,
    )


def inspect_python_source(
    source: str,
    rel_path: str,
    imports: list[ExtractedImport],
    dynamic_imports: list[DynamicImportCall],
    sdk_calls: list[SdkCallPattern],
    http_endpoints: list[HttpEndpointCall],
    docstrings: list[DocstringEntry],
    warnings: list[ScanWarning],
) -> bool:
    """Inspect Python source purely via ast.parse() without importing or executing code."""
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.SYNTAX_ERROR,
                source_file=rel_path,
                line_number=exc.lineno if exc.lineno and exc.lineno >= 1 else None,
                message=f"Python SyntaxError: {exc.msg}",
            )
        )
        return False
    except (ValueError, RecursionError, MemoryError) as exc:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.SYNTAX_ERROR,
                source_file=rel_path,
                message=f"Python AST inspection aborted ({type(exc).__name__}): {exc}",
            )
        )
        return False

    try:
        docstring = ast.get_docstring(tree, clean=True)
        if docstring:
            docstrings.append(DocstringEntry(source_file=rel_path, text=docstring[:2000]))

        nodes = list(ast.walk(tree))
        (
            const_strs,
            importlib_aliases,
            builtins_aliases,
            getattr_aliases,
            dynamic_fn_aliases,
            dynamic_factory_fns,
            http_fn_aliases,
            http_module_aliases,
            http_ctor_aliases,
            http_client_vars,
        ) = _propagate_aliases_and_constants(tree, nodes)
    except (RecursionError, MemoryError) as exc:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.SYNTAX_ERROR,
                source_file=rel_path,
                message=f"Python AST inspection aborted ({type(exc).__name__}): {exc}",
            )
        )
        return False

    handled_inner_calls: set[int] = set()
    seen_dynamic: set[tuple[int, str, str | None]] = set()
    seen_http: set[tuple[int, str]] = set()

    def _record_dynamic(line_no: int, call_expr: str, target_arg: str | None) -> None:
        key = (line_no, call_expr, target_arg)
        if key not in seen_dynamic:
            seen_dynamic.add(key)
            dynamic_imports.append(
                DynamicImportCall(
                    source_file=rel_path,
                    line_number=line_no,
                    call_expression=call_expr,
                    target_arg=target_arg,
                )
            )

    def _record_http(line_no: int, client_lib: str, raw_url: str) -> None:
        parsed = _sanitize_http_url(raw_url)
        if parsed is None:
            return
        host, path, sanitized = parsed
        if match_http_ai_endpoint(host, path) is None:
            return
        key = (line_no, sanitized)
        if key not in seen_http:
            seen_http.add(key)
            http_endpoints.append(
                HttpEndpointCall(
                    source_file=rel_path,
                    line_number=line_no,
                    client_library=client_lib,
                    host=host,
                    sanitized_url=sanitized,
                )
            )

    def _is_getattr_dynamic_call(call: ast.Call) -> bool:
        sym = call_symbol_name(call.func)
        if not sym or (
            sym not in getattr_aliases and sym not in {f"{b}.getattr" for b in builtins_aliases}
        ):
            return False
        if len(call.args) < 2:
            return False
        attr_name = _eval_static_str(call.args[1], const_strs)
        return attr_name in _DYNAMIC_ATTR_TARGETS

    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(
                    ExtractedImport(
                        source_file=rel_path,
                        line_number=node.lineno,
                        module_name=alias.name,
                        imported_names=[],
                    )
                )
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(
                ExtractedImport(
                    source_file=rel_path,
                    line_number=node.lineno,
                    module_name=node.module,
                    imported_names=[alias.name for alias in node.names],
                )
            )
        elif isinstance(node, ast.Call):
            if id(node) in handled_inner_calls:
                continue

            if isinstance(node.func, ast.Call):
                if _is_getattr_dynamic_call(node.func):
                    handled_inner_calls.add(id(node.func))
                    arg0 = _eval_static_str(node.args[0], const_strs) if node.args else None
                    _record_dynamic(node.lineno, "getattr(...)(...)", arg0)
                    continue
                inner_sym = call_symbol_name(node.func.func)
                if inner_sym and inner_sym in dynamic_factory_fns:
                    handled_inner_calls.add(id(node.func))
                    arg0 = _eval_static_str(node.args[0], const_strs) if node.args else None
                    _record_dynamic(node.lineno, f"{inner_sym}()(...)", arg0)
                    continue

            symbol = call_symbol_name(node.func)
            if not symbol:
                continue

            if _is_getattr_dynamic_call(node):
                _record_dynamic(node.lineno, f"{symbol}(...)", None)
                continue

            if (
                symbol in dynamic_fn_aliases
                or symbol.endswith((".__import__", ".import_module"))
                or symbol in {f"{name}.import_module" for name in importlib_aliases}
                or symbol
                in {
                    f"{name}.{attr}"
                    for name in builtins_aliases
                    for attr in ("__import__", "exec", "eval")
                }
            ):
                target_arg = _eval_static_str(node.args[0], const_strs) if node.args else None
                _record_dynamic(node.lineno, f"{symbol}(...)", target_arg)
                continue

            ctor = _resolve_http_constructor(
                node, http_module_aliases, http_ctor_aliases, const_strs
            )
            if ctor is not None and ctor[1] is not None:
                _record_http(node.lineno, ctor[0], ctor[1])

            if isinstance(node.func, ast.Name) and symbol in http_fn_aliases:
                mod_name, method_name = http_fn_aliases[symbol]
                raw_url = _resolve_call_url_arg(node, method_name, const_strs)
                if raw_url is not None:
                    _record_http(node.lineno, mod_name, raw_url)

            for http_alias, mod_name in http_module_aliases.items():
                if symbol.startswith(f"{http_alias}."):
                    method_name = symbol[len(http_alias) + 1 :]
                    allowed_methods = _HTTP_MODULE_METHODS.get(mod_name, frozenset())
                    if method_name in allowed_methods:
                        raw_url = _resolve_call_url_arg(node, method_name, const_strs)
                        if raw_url is not None:
                            _record_http(node.lineno, mod_name, raw_url)

            if isinstance(node.func, ast.Attribute) and node.func.attr in _HTTP_METHODS:
                client_info: tuple[str, str | None] | None = None
                if isinstance(node.func.value, ast.Name):
                    client_info = http_client_vars.get(node.func.value.id)
                elif isinstance(node.func.value, ast.Call):
                    client_info = _resolve_http_constructor(
                        node.func.value,
                        http_module_aliases,
                        http_ctor_aliases,
                        const_strs,
                    )
                if client_info is not None:
                    client_lib, base_url = client_info
                    raw_url = _resolve_call_url_arg(node, node.func.attr, const_strs)
                    if raw_url is not None:
                        combined = _join_base_url(base_url, raw_url) if base_url else raw_url
                        if combined is not None:
                            _record_http(node.lineno, client_lib, combined)

            leaf = symbol.rsplit(".", maxsplit=1)[-1]
            top = symbol.split(".", maxsplit=1)[0]
            if leaf in _KNOWN_SDK_CALL_SYMBOLS or top == "face_recognition":
                sdk_calls.append(
                    SdkCallPattern(
                        source_file=rel_path,
                        line_number=node.lineno,
                        symbol=leaf if leaf in _KNOWN_SDK_CALL_SYMBOLS else top,
                        evidence=f"{symbol}(...)",
                    )
                )

    return True
