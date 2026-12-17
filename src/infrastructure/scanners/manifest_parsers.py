"""Hardened manifest parsers for monorepos, safe -r requirements, package.json, and AI manifests."""

from __future__ import annotations

import json
import posixpath
import re
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

import yaml

from domain.entities.prefilter import (
    AiManifestIntent,
    DependencyEntry,
    EnvKeyEntry,
    ScanWarning,
    ScanWarningCode,
    SignalSource,
)

MAX_REQUIREMENTS_DEPTH: Final[int] = 8
MAX_REQUIREMENTS_FILES: Final[int] = 64
ENV_TEMPLATE_NAMES: Final[frozenset[str]] = frozenset(
    {".env.example", ".env.template", ".env.sample"}
)
MANIFEST_NAMES: Final[frozenset[str]] = frozenset({"ai-manifest.yaml", "ai-manifest.yml"})

_ENV_KEY_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")
_PKG_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_NPM_DEPENDENCY_SECTIONS: Final[tuple[str, ...]] = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
)


def normalize_pep503(name: str) -> str:
    """Normalize Python distribution names per PEP 503."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def is_excluded_env_name(name: str) -> bool:
    """Return True for .env and any non-template .env.* secret file."""
    lower_name = name.lower()
    return lower_name == ".env" or (
        lower_name.startswith(".env.") and lower_name not in ENV_TEMPLATE_NAMES
    )


def is_pyproject_name(lower_name: str) -> bool:
    """Return True when filename is pyproject.toml."""
    return lower_name == "pyproject.toml"


def is_requirements_name(lower_name: str) -> bool:
    """Return True for requirements*.txt filenames."""
    return lower_name == "requirements.txt" or (
        lower_name.startswith("requirements") and lower_name.endswith(".txt")
    )


def is_package_json_name(lower_name: str) -> bool:
    """Return True when filename is package.json."""
    return lower_name == "package.json"


def is_manifest_name(lower_name: str) -> bool:
    """Return True for ai-manifest.yaml / ai-manifest.yml."""
    return lower_name in MANIFEST_NAMES


def is_escaping_symlink(path: Path, root_resolved: Path) -> bool:
    """Return True when a symlink resolves outside the repository root."""
    if not path.is_symlink():
        return False
    try:
        resolved = path.resolve(strict=False)
    except OSError:
        return True
    return not resolved.is_relative_to(root_resolved)


def _extract_requirement_include(stripped: str) -> str | None:
    if stripped == "-r":
        return ""
    if stripped.startswith("-r"):
        return stripped[2:].strip()
    if stripped == "--requirement":
        return ""
    if stripped.startswith("--requirement="):
        return stripped[len("--requirement=") :].strip()
    if (
        len(stripped) > len("--requirement")
        and stripped.startswith("--requirement")
        and stripped[len("--requirement")].isspace()
    ):
        return stripped[len("--requirement") :].strip()
    return None


def _parse_requirements_recursive(
    target_rel: str,
    *,
    read_fn: Callable[[str], str | None],
    resolve_fn: Callable[[str, str], str | None],
    dependencies: list[DependencyEntry],
    warnings: list[ScanWarning],
    active_stack: set[str],
    parsed_files: set[str],
    depth: int,
) -> None:
    if target_rel in active_stack:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.MALFORMED_MANIFEST,
                source_file=target_rel,
                message=f"Cyclic requirements include detected for {target_rel}.",
            )
        )
        return
    if target_rel in parsed_files:
        return
    if depth > MAX_REQUIREMENTS_DEPTH:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.MALFORMED_MANIFEST,
                source_file=target_rel,
                message=f"Requirements include depth exceeded {MAX_REQUIREMENTS_DEPTH}.",
            )
        )
        return
    if len(parsed_files) >= MAX_REQUIREMENTS_FILES:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.MALFORMED_MANIFEST,
                source_file=target_rel,
                message=f"Requirements include file limit ({MAX_REQUIREMENTS_FILES}) exceeded.",
            )
        )
        return

    text = read_fn(target_rel)
    if text is None:
        return

    parsed_files.add(target_rel)
    active_stack.add(target_rel)
    try:
        for line_no, raw_line in enumerate(text.splitlines(), start=1):
            stripped = raw_line.split("#", maxsplit=1)[0].strip()
            if not stripped:
                continue
            include_arg = _extract_requirement_include(stripped)
            if include_arg is not None:
                if not include_arg:
                    warnings.append(
                        ScanWarning(
                            code=ScanWarningCode.MALFORMED_MANIFEST,
                            source_file=target_rel,
                            line_number=line_no,
                            message="Empty -r/--requirement directive.",
                        )
                    )
                    continue
                resolved_child = resolve_fn(target_rel, include_arg)
                if resolved_child is not None:
                    _parse_requirements_recursive(
                        resolved_child,
                        read_fn=read_fn,
                        resolve_fn=resolve_fn,
                        dependencies=dependencies,
                        warnings=warnings,
                        active_stack=active_stack,
                        parsed_files=parsed_files,
                        depth=depth + 1,
                    )
                continue
            if stripped.startswith("-"):
                continue
            match = _PKG_NAME_RE.match(stripped)
            if match:
                dependencies.append(
                    DependencyEntry(
                        source_file=target_rel,
                        line_number=line_no,
                        package_name=normalize_pep503(match.group(1)),
                        source=SignalSource.REQUIREMENTS_TXT,
                    )
                )
    finally:
        active_stack.discard(target_rel)


def parse_requirements_file_disk(
    file_path: Path,
    root_resolved: Path,
    dependencies: list[DependencyEntry],
    warnings: list[ScanWarning],
    *,
    max_file_bytes: int,
    parsed_files: set[str] | None = None,
) -> None:
    """Parse a disk requirements file and safely follow -r/--requirement includes within root."""
    shared_parsed = parsed_files if parsed_files is not None else set()
    active_stack: set[str] = set()
    rel_start = file_path.resolve(strict=False).relative_to(root_resolved).as_posix()

    def _resolve_disk(parent_rel: str, raw_target: str) -> str | None:
        cleaned = raw_target.strip().strip("\"'").replace("\\", "/")
        if not cleaned or cleaned.startswith("/") or _WINDOWS_DRIVE_RE.match(cleaned):
            warnings.append(
                ScanWarning(
                    code=ScanWarningCode.MALFORMED_MANIFEST,
                    source_file=parent_rel,
                    message=f"Rejected non-relative requirements include target: {raw_target!r}",
                )
            )
            return None
        parent_dir = (root_resolved / parent_rel).parent
        candidate = parent_dir / cleaned
        if is_escaping_symlink(candidate, root_resolved):
            warnings.append(
                ScanWarning(
                    code=ScanWarningCode.SYMLINK_OUTSIDE_ROOT,
                    source_file=parent_rel,
                    message=(
                        "Skipped requirements include symlink resolving outside repository root."
                    ),
                )
            )
            return None
        try:
            resolved = candidate.resolve(strict=False)
        except OSError as exc:
            warnings.append(
                ScanWarning(
                    code=ScanWarningCode.MALFORMED_MANIFEST,
                    source_file=parent_rel,
                    message=f"Failed to resolve requirements include {cleaned!r}: {exc}",
                )
            )
            return None
        if not resolved.is_relative_to(root_resolved):
            warnings.append(
                ScanWarning(
                    code=ScanWarningCode.MALFORMED_MANIFEST,
                    source_file=parent_rel,
                    message="Rejected requirements include resolving outside repository root.",
                )
            )
            return None
        if is_excluded_env_name(candidate.name) or is_excluded_env_name(resolved.name):
            warnings.append(
                ScanWarning(
                    code=ScanWarningCode.MALFORMED_MANIFEST,
                    source_file=parent_rel,
                    message="Rejected requirements include targeting excluded .env file.",
                )
            )
            return None
        if not resolved.exists() or not resolved.is_file():
            warnings.append(
                ScanWarning(
                    code=ScanWarningCode.MALFORMED_MANIFEST,
                    source_file=parent_rel,
                    message=f"Included requirements file not found: {cleaned}",
                )
            )
            return None
        return resolved.relative_to(root_resolved).as_posix()

    def _read_disk(rel_path: str) -> str | None:
        target = root_resolved / rel_path
        try:
            size = target.stat().st_size
        except OSError as exc:
            warnings.append(
                ScanWarning(
                    code=ScanWarningCode.DECODE_ERROR,
                    source_file=rel_path,
                    message=f"Failed to stat {rel_path}: {exc}",
                )
            )
            return None
        if size > max_file_bytes:
            warnings.append(
                ScanWarning(
                    code=ScanWarningCode.FILE_TOO_LARGE,
                    source_file=rel_path,
                    message=f"File exceeds {max_file_bytes} bytes limit ({size} bytes).",
                )
            )
            return None
        try:
            return target.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            warnings.append(
                ScanWarning(
                    code=ScanWarningCode.DECODE_ERROR,
                    source_file=rel_path,
                    message=f"Failed to read {rel_path}: {exc}",
                )
            )
            return None

    _parse_requirements_recursive(
        rel_start,
        read_fn=_read_disk,
        resolve_fn=_resolve_disk,
        dependencies=dependencies,
        warnings=warnings,
        active_stack=active_stack,
        parsed_files=shared_parsed,
        depth=0,
    )


def parse_requirements_inline(
    entry_rel_path: str,
    inline_files: dict[str, str],
    dependencies: list[DependencyEntry],
    warnings: list[ScanWarning],
    *,
    max_file_bytes: int,
    parsed_files: set[str] | None = None,
) -> None:
    """Parse an inline requirements file and safely follow -r/--requirement includes."""
    shared_parsed = parsed_files if parsed_files is not None else set()
    active_stack: set[str] = set()

    def _resolve_inline(parent_rel: str, raw_target: str) -> str | None:
        cleaned = raw_target.strip().strip("\"'").replace("\\", "/")
        if not cleaned or cleaned.startswith("/") or _WINDOWS_DRIVE_RE.match(cleaned):
            warnings.append(
                ScanWarning(
                    code=ScanWarningCode.MALFORMED_MANIFEST,
                    source_file=parent_rel,
                    message=f"Rejected non-relative requirements include target: {raw_target!r}",
                )
            )
            return None
        parent_dir = posixpath.dirname(parent_rel)
        joined = posixpath.join(parent_dir, cleaned) if parent_dir else cleaned
        normalized = posixpath.normpath(joined)
        if (
            normalized == "."
            or normalized == ".."
            or normalized.startswith("../")
            or normalized.startswith("/")
        ):
            warnings.append(
                ScanWarning(
                    code=ScanWarningCode.MALFORMED_MANIFEST,
                    source_file=parent_rel,
                    message="Rejected requirements include escaping repository root.",
                )
            )
            return None
        leaf_name = normalized.rsplit("/", maxsplit=1)[-1]
        if is_excluded_env_name(leaf_name):
            warnings.append(
                ScanWarning(
                    code=ScanWarningCode.MALFORMED_MANIFEST,
                    source_file=parent_rel,
                    message="Rejected requirements include targeting excluded .env file.",
                )
            )
            return None
        if normalized not in inline_files:
            warnings.append(
                ScanWarning(
                    code=ScanWarningCode.MALFORMED_MANIFEST,
                    source_file=parent_rel,
                    message=f"Included requirements file not found: {normalized}",
                )
            )
            return None
        return normalized

    def _read_inline(rel_path: str) -> str | None:
        content = inline_files.get(rel_path)
        if content is None:
            return None
        size = len(content.encode("utf-8"))
        if size > max_file_bytes:
            warnings.append(
                ScanWarning(
                    code=ScanWarningCode.FILE_TOO_LARGE,
                    source_file=rel_path,
                    message=f"File exceeds {max_file_bytes} bytes limit ({size} bytes).",
                )
            )
            return None
        return content

    _parse_requirements_recursive(
        entry_rel_path,
        read_fn=_read_inline,
        resolve_fn=_resolve_inline,
        dependencies=dependencies,
        warnings=warnings,
        active_stack=active_stack,
        parsed_files=shared_parsed,
        depth=0,
    )


def parse_pyproject_text(
    text: str,
    rel_path: str,
    dependencies: list[DependencyEntry],
    warnings: list[ScanWarning],
) -> None:
    """Parse pyproject.toml dependencies via stdlib tomllib."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.MALFORMED_MANIFEST,
                source_file=rel_path,
                message=f"Malformed pyproject.toml: {exc}",
            )
        )
        return

    raw_specs: list[str] = []
    project = data.get("project")
    if isinstance(project, dict):
        deps = project.get("dependencies")
        if isinstance(deps, list):
            raw_specs.extend(item for item in deps if isinstance(item, str))
        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for group_deps in opt_deps.values():
                if isinstance(group_deps, list):
                    raw_specs.extend(item for item in group_deps if isinstance(item, str))

    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, dict):
        for group_deps in dep_groups.values():
            if isinstance(group_deps, list):
                raw_specs.extend(item for item in group_deps if isinstance(item, str))

    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    poetry_deps = poetry.get("dependencies") if isinstance(poetry, dict) else None
    if isinstance(poetry_deps, dict):
        for pkg_key in poetry_deps:
            if isinstance(pkg_key, str) and pkg_key.lower() != "python":
                raw_specs.append(pkg_key)

    for spec in raw_specs:
        match = _PKG_NAME_RE.match(spec.strip())
        if match:
            dependencies.append(
                DependencyEntry(
                    source_file=rel_path,
                    package_name=normalize_pep503(match.group(1)),
                    source=SignalSource.PYPROJECT_TOML,
                )
            )


def parse_package_json_text(
    text: str,
    rel_path: str,
    dependencies: list[DependencyEntry],
    warnings: list[ScanWarning],
) -> None:
    """Parse package.json JS/TS dependencies via stdlib json.loads()."""
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.MALFORMED_MANIFEST,
                source_file=rel_path,
                message=f"Malformed package.json: {exc}",
            )
        )
        return

    if not isinstance(data, dict):
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.MALFORMED_MANIFEST,
                source_file=rel_path,
                message=f"Manifest {rel_path} must be a JSON object.",
            )
        )
        return

    seen_in_file: set[str] = set()
    for section in _NPM_DEPENDENCY_SECTIONS:
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for pkg_name in block:
            if not isinstance(pkg_name, str):
                continue
            normalized = pkg_name.strip().lower()
            if normalized and normalized not in seen_in_file:
                seen_in_file.add(normalized)
                dependencies.append(
                    DependencyEntry(
                        source_file=rel_path,
                        package_name=normalized,
                        source=SignalSource.PACKAGE_JSON,
                    )
                )


def parse_env_template_text(text: str, rel_path: str, env_keys: list[EnvKeyEntry]) -> None:
    """Extract environment variable key names only from .env.example-style templates."""
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _ENV_KEY_RE.match(line)
        if match:
            env_keys.append(
                EnvKeyEntry(
                    source_file=rel_path,
                    line_number=line_no,
                    key_name=match.group(1),
                )
            )


def parse_ai_manifest_text(
    text: str,
    rel_path: str,
    warnings: list[ScanWarning],
) -> tuple[AiManifestIntent | None, dict[str, str]]:
    """Parse ai-manifest.yaml exclusively via yaml.safe_load()."""
    try:
        loaded: Any = yaml.safe_load(text)
    except yaml.constructor.ConstructorError as exc:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.UNSAFE_YAML,
                source_file=rel_path,
                message=f"Unsafe YAML construct rejected in {rel_path}: {exc}",
            )
        )
        return None, {}
    except yaml.YAMLError as exc:
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.MALFORMED_MANIFEST,
                source_file=rel_path,
                message=f"Malformed YAML in {rel_path}: {exc}",
            )
        )
        return None, {}

    if not isinstance(loaded, dict):
        warnings.append(
            ScanWarning(
                code=ScanWarningCode.MALFORMED_MANIFEST,
                source_file=rel_path,
                message=f"Manifest {rel_path} must be a YAML mapping.",
            )
        )
        return None, {}

    def _opt_str(key: str) -> str | None:
        val = loaded.get(key)
        if val is None:
            return None
        if not isinstance(val, str):
            return str(val).strip() or None
        return val.strip() or None

    def _str_list(key: str) -> list[str]:
        val = loaded.get(key)
        if not isinstance(val, list):
            return []
        return [str(item).strip() for item in val if str(item).strip()]

    intent = AiManifestIntent(
        system_name=_opt_str("system_name"),
        intended_purpose=_opt_str("intended_purpose"),
        domain=_opt_str("domain"),
        deployment_context=_opt_str("deployment_context"),
        human_oversight=_opt_str("human_oversight"),
        data_categories=_str_list("data_categories"),
        approved_providers=[p.lower() for p in _str_list("approved_providers")],
        target_jurisdiction=_opt_str("target_jurisdiction"),
    )

    free_text: dict[str, str] = {}
    for field_name in (
        "system_name",
        "intended_purpose",
        "domain",
        "deployment_context",
        "human_oversight",
    ):
        value = getattr(intent, field_name)
        if isinstance(value, str) and value:
            free_text[field_name] = value

    return intent, free_text


def aggregate_ai_manifests(
    entries: list[tuple[str, AiManifestIntent, dict[str, str]]],
) -> tuple[AiManifestIntent | None, dict[str, str]]:
    """Aggregate root and subdirectory AI manifests deterministically."""
    if not entries:
        return None, {}

    sorted_entries = sorted(entries, key=lambda item: ("/" in item[0], item[0]))
    root_entry = next((entry for entry in sorted_entries if "/" not in entry[0]), None)

    merged_free_text: dict[str, str] = {}
    for rel_path, _, free_text in sorted_entries:
        is_root = "/" not in rel_path
        for field_name, value in free_text.items():
            key = field_name if is_root else f"{rel_path}:{field_name}"
            merged_free_text[key] = value

    def _first_scalar(attr: str) -> str | None:
        if root_entry is not None:
            root_val = getattr(root_entry[1], attr)
            if root_val:
                return str(root_val)
        for _, intent, _ in sorted_entries:
            val = getattr(intent, attr)
            if val:
                return str(val)
        return None

    data_categories: list[str] = []
    seen_cats: set[str] = set()
    for _, intent, _ in sorted_entries:
        for cat in intent.data_categories:
            if cat not in seen_cats:
                seen_cats.add(cat)
                data_categories.append(cat)

    if root_entry is not None:
        approved_providers = list(root_entry[1].approved_providers)
    else:
        provider_lists = [set(intent.approved_providers) for _, intent, _ in sorted_entries]
        if len(provider_lists) == 1:
            approved_providers = sorted(provider_lists[0])
        else:
            common = set.intersection(*provider_lists)
            approved_providers = sorted(common)

    aggregated = AiManifestIntent(
        system_name=_first_scalar("system_name"),
        intended_purpose=_first_scalar("intended_purpose"),
        domain=_first_scalar("domain"),
        deployment_context=_first_scalar("deployment_context"),
        human_oversight=_first_scalar("human_oversight"),
        data_categories=data_categories,
        approved_providers=approved_providers,
        target_jurisdiction=_first_scalar("target_jurisdiction"),
    )
    return aggregated, merged_free_text
