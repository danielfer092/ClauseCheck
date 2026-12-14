"""Unit tests for Sprint 4 supply-chain dependencies, hygiene rules, and inventory tooling."""

from __future__ import annotations

import importlib.util
import json
import tomllib
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def test_pyproject_declares_minimal_observability_sdks() -> None:
    """pyproject.toml must declare the minimal required ADR-0006 observability SDKs."""
    pyproject = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    raw_deps: list[str] = pyproject["project"]["dependencies"]
    dep_names = {
        entry.split(">=")[0].split("==")[0].split("[")[0].strip().lower() for entry in raw_deps
    }
    expected = {
        "opentelemetry-api",
        "opentelemetry-sdk",
        "opentelemetry-exporter-otlp-proto-http",
        "prometheus-client",
        "sentry-sdk",
        "langfuse",
        "langsmith",
    }
    missing = expected - dep_names
    assert not missing, f"Missing observability dependencies in pyproject.toml: {sorted(missing)}"


def test_gitignore_and_dockerignore_exclude_local_and_logs() -> None:
    """Both .gitignore and .dockerignore must exclude .local/ and logs/."""
    gitignore_lines = {
        line.strip()
        for line in (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    }
    dockerignore_lines = {
        line.strip()
        for line in (PROJECT_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    }
    for required in (".local/", "logs/"):
        assert required in gitignore_lines, f"{required} missing from .gitignore"
        assert required in dockerignore_lines, f"{required} missing from .dockerignore"


def test_env_example_documents_observability_settings_without_real_secrets() -> None:
    """.env.example documents Sprint 4 Mode 0 defaults without leaking real secrets."""
    env_text = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    required_keys = (
        "OBSERVABILITY_HASH_TENANT_ID",
        "OBSERVABILITY_HMAC_KEY",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OBSERVABILITY_METRICS_ENABLED",
        "OBSERVABILITY_METRICS_TOKEN",
        "SENTRY_DSN",
        "OBSERVABILITY_LLM_BACKEND",
        "LANGFUSE_HOST",
        "SECURITY_AUDIT_STREAM",
    )
    for key in required_keys:
        assert key in env_text, f"{key} missing from .env.example"
    assert "OBSERVABILITY_LLM_BACKEND=none" in env_text
    assert "SECURITY_AUDIT_STREAM=stderr" in env_text


def test_docker_compose_observability_profile_loopback_and_log_rotation() -> None:
    """docker-compose.yml isolates observability profile on 127.0.0.1 with json-file rotation."""
    compose = yaml.safe_load((PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services: dict[str, dict[str, object]] = compose["services"]
    assert "postgres" in services
    assert "profiles" not in services["postgres"]

    obs_services = ("otel-collector", "tempo", "prometheus", "loki", "grafana")
    for svc_name in obs_services:
        assert svc_name in services, f"Missing observability service {svc_name!r}"
        svc = services[svc_name]
        assert svc.get("profiles") == ["observability"]
        ports = svc.get("ports") or []
        assert isinstance(ports, list)
        for port_entry in ports:
            assert str(port_entry).startswith("127.0.0.1:"), (
                f"Service {svc_name} port {port_entry!r} must bind strictly to 127.0.0.1"
            )

    for svc_name, svc in services.items():
        logging_cfg = svc.get("logging")
        assert isinstance(logging_cfg, dict), f"Missing logging rotation config on {svc_name}"
        assert logging_cfg.get("driver") == "json-file"
        opts = logging_cfg.get("options")
        assert isinstance(opts, dict)
        assert opts.get("max-size") == "10m"
        assert opts.get("max-file") == "5"


def test_deploy_observability_configs_and_grafana_trace_correlation() -> None:
    """deploy/observability/*.yaml parse cleanly and wire Tempo/Prometheus/Loki trace_id."""
    obs_dir = PROJECT_ROOT / "deploy" / "observability"
    expected_files = (
        "otel-collector-config.yaml",
        "tempo.yaml",
        "prometheus.yml",
        "loki-config.yaml",
        "grafana-datasources.yaml",
    )
    for filename in expected_files:
        file_path = obs_dir / filename
        assert file_path.exists(), f"Missing {file_path}"
        parsed = yaml.safe_load(file_path.read_text(encoding="utf-8"))
        assert isinstance(parsed, dict)

    datasources_text = (obs_dir / "grafana-datasources.yaml").read_text(encoding="utf-8")
    assert "Tempo" in datasources_text
    assert "Prometheus" in datasources_text
    assert "Loki" in datasources_text
    assert "trace_id" in datasources_text


def test_dependency_inventory_generator_offline_and_adr0006_accepted(tmp_path: Path) -> None:
    """scripts/generate_dependency_inventory.py classifies direct vs transitive offline."""
    script_path = PROJECT_ROOT / "scripts" / "generate_dependency_inventory.py"
    assert script_path.exists()
    script_source = script_path.read_text(encoding="utf-8")
    assert "shell=True" not in script_source

    spec = importlib.util.spec_from_file_location("generate_dependency_inventory", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    generate_dependency_inventory = module.generate_dependency_inventory

    md_path, json_path = generate_dependency_inventory(
        project_root=PROJECT_ROOT,
        output_dir=tmp_path / ".local",
    )
    assert md_path.exists()
    assert json_path.exists()
    md_text = md_path.read_text(encoding="utf-8")
    data = json.loads(json_path.read_text(encoding="utf-8"))

    packages = {pkg["name"]: pkg for pkg in data["packages"]}
    assert packages["opentelemetry-sdk"]["kind"] == "direct"
    assert packages["sentry-sdk"]["kind"] == "direct"
    assert packages["protobuf"]["kind"] == "transitive"
    assert "uv lock --check" in md_text
    assert "pip-audit --strict --skip-editable" in md_text
    assert "uv lock --upgrade-package" in md_text

    adr_path = PROJECT_ROOT / "docs" / "adr" / "0006-privacy-preserving-observability.md"
    adr_text = adr_path.read_text(encoding="utf-8")
    index_text = (PROJECT_ROOT / "docs" / "adr" / "0000-index.md").read_text(encoding="utf-8")
    assert "- **Status:** Accepted" in adr_text
    assert (
        "| [0006](0006-privacy-preserving-observability.md) | "
        "Privacy-Preserving Observability, Security Audit Trail, and Intrusion Alerting "
        "| Accepted |"
    ) in index_text
