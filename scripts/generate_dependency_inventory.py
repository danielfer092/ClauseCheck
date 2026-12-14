"""Offline dependency inventory generator writing git-ignored reports under .local/."""

from __future__ import annotations

import argparse
import importlib.metadata as importlib_metadata
import json
import re
import tomllib
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_PEP503_RE = re.compile(r"[-_.]+")
_REQ_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")


def _normalize_name(name: str) -> str:
    return _PEP503_RE.sub("-", name.strip()).lower()


def _extract_declared_direct_names(pyproject: dict[str, Any]) -> dict[str, set[str]]:
    groups: dict[str, set[str]] = {"runtime": set(), "dev": set()}
    project = pyproject.get("project", {})
    for req in project.get("dependencies", []):
        match = _REQ_NAME_RE.match(str(req).strip())
        if match:
            groups["runtime"].add(_normalize_name(match.group(1)))
    opt = project.get("optional-dependencies", {})
    for group_name, reqs in opt.items():
        bucket = groups.setdefault(str(group_name), set())
        for req in reqs:
            match = _REQ_NAME_RE.match(str(req).strip())
            if match:
                bucket.add(_normalize_name(match.group(1)))
    return groups


def _installed_license(pkg_name: str) -> str:
    try:
        meta = importlib_metadata.metadata(pkg_name)
    except importlib_metadata.PackageNotFoundError:
        return "unknown"
    license_val = meta.get("License-Expression") or meta.get("License") or "unknown"
    cleaned = str(license_val).strip().splitlines()[0][:80]
    return cleaned if cleaned else "unknown"


def generate_dependency_inventory(
    *,
    project_root: Path | None = None,
    output_dir: Path | None = None,
) -> tuple[Path, Path]:
    """Build direct vs. transitive inventory from pyproject.toml + uv.lock without network."""
    root = (project_root or Path.cwd()).resolve()
    target_dir = output_dir or (root / ".local")
    target_dir.mkdir(parents=True, exist_ok=True)

    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    lock_data = tomllib.loads((root / "uv.lock").read_text(encoding="utf-8"))

    declared_groups = _extract_declared_direct_names(pyproject)
    all_direct = set().union(*declared_groups.values())
    project_pkg_name = _normalize_name(str(pyproject.get("project", {}).get("name", "")))

    packages_raw: list[dict[str, Any]] = lock_data.get("package", [])
    reverse_deps: dict[str, set[str]] = {}
    for pkg in packages_raw:
        parent_name = _normalize_name(str(pkg.get("name", "")))
        for dep in pkg.get("dependencies", []):
            child_name = _normalize_name(str(dep.get("name", "")))
            if parent_name != project_pkg_name:
                reverse_deps.setdefault(child_name, set()).add(parent_name)

    inventory_items: list[dict[str, object]] = []
    for pkg in sorted(packages_raw, key=lambda item: _normalize_name(str(item.get("name", "")))):
        name = _normalize_name(str(pkg.get("name", "")))
        if not name or name == project_pkg_name:
            continue
        version = str(pkg.get("version", "unknown"))
        is_direct = name in all_direct
        groups = sorted(g for g, names in declared_groups.items() if name in names)
        inventory_items.append(
            {
                "name": name,
                "version": version,
                "kind": "direct" if is_direct else "transitive",
                "groups": groups,
                "parents": sorted(reverse_deps.get(name, set()))[:8],
                "license": _installed_license(name),
            }
        )

    generated_at = datetime.now(UTC).isoformat()
    direct_count = sum(1 for item in inventory_items if item["kind"] == "direct")
    transitive_count = len(inventory_items) - direct_count

    json_payload = {
        "generated_at_utc": generated_at,
        "project": project_pkg_name,
        "total_packages": len(inventory_items),
        "direct_count": direct_count,
        "transitive_count": transitive_count,
        "packages": inventory_items,
    }
    json_path = target_dir / "dependency-inventory.json"
    json_path.write_text(json.dumps(json_payload, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# ClauseCheck Local Dependency Inventory (Git-Ignored)",
        "",
        f"- **Generated (UTC):** `{generated_at}`",
        f"- **Total Locked Packages:** `{len(inventory_items)}` "
        f"(`{direct_count}` direct / `{transitive_count}` transitive)",
        "",
        "## Quick Audit & CVE Remediation Playbook",
        "",
        "```powershell",
        "# 1. Verify uv.lock consistency",
        "uv lock --check",
        "",
        "# 2. Scan locked dependencies for known CVEs",
        "uv run pip-audit --strict --skip-editable",
        "",
        "# 3. Upgrade a vulnerable transitive or direct package cleanly",
        "uv lock --upgrade-package <package-name>",
        "uv sync --extra dev",
        "uv run pip-audit --strict --skip-editable",
        "```",
        "",
        "## Locked Package Inventory",
        "",
        "| Package | Version | Kind | Groups / Direct Parents | License |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for item in inventory_items:
        groups_list = item["groups"]
        parents_list = item["parents"]
        detail = (
            ", ".join(groups_list)
            if isinstance(groups_list, list) and groups_list
            else (", ".join(parents_list) if isinstance(parents_list, list) else "-")
        )
        lines.append(
            f"| `{item['name']}` | `{item['version']}` | `{item['kind']}` "
            f"| {detail or '-'} | {item['license']} |"
        )

    md_path = target_dir / "dependency-inventory.md"
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return md_path, json_path


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for local dependency inventory generation."""
    parser = argparse.ArgumentParser(
        prog="generate-dependency-inventory",
        description="Generate git-ignored dependency inventory under .local/.",
    )
    parser.add_argument(
        "--output-dir",
        default=".local",
        help="Target output directory (default: .local).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    root = Path.cwd().resolve()
    out_dir = Path(args.output_dir)
    resolved_out = out_dir if out_dir.is_absolute() else (root / out_dir)
    md_path, json_path = generate_dependency_inventory(project_root=root, output_dir=resolved_out)
    print(f"Generated {md_path} and {json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
