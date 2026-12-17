"""Unit tests for the pure zero-cost pre-filter rule evaluator."""

from __future__ import annotations

import pytest

from domain.entities.prefilter import (
    AiManifestIntent,
    DependencyEntry,
    DynamicImportCall,
    EnvKeyEntry,
    ExtractedImport,
    HttpEndpointCall,
    RepositoryScanSnapshot,
    ScanWarning,
    ScanWarningCode,
    SdkCallPattern,
    SignalCategory,
    SignalSource,
    UntrustedContext,
)
from domain.services.prefilter_evaluator import (
    evaluate_prefilter_snapshot,
    match_http_ai_endpoint,
)


def test_clean_utility_repository_short_circuits_at_zero_cost() -> None:
    """Clean repos with standard-library imports only skip LLM audit and human review."""
    snapshot = RepositoryScanSnapshot(
        repository_root_name="utils-repo",
        scanned_python_files=2,
        imports=[
            ExtractedImport(source_file="src/calc.py", line_number=1, module_name="math"),
            ExtractedImport(source_file="src/calc.py", line_number=2, module_name="json"),
        ],
        dependencies=[
            DependencyEntry(
                source_file="pyproject.toml",
                package_name="pydantic",
                source=SignalSource.PYPROJECT_TOML,
            )
        ],
    )
    assessment = evaluate_prefilter_snapshot(snapshot)
    assert assessment.signals == []
    assert assessment.requires_llm_audit is False
    assert assessment.needs_human_review is False
    assert assessment.escalation_reasons == []
    assert assessment.candidate_regulatory_tags == []


def test_biometrics_without_intent_context_escalates_for_human_review() -> None:
    """Biometrics signal with missing manifest and short README sets needs_human_review=True."""
    snapshot = RepositoryScanSnapshot(
        repository_root_name="vision-app",
        scanned_python_files=1,
        imports=[
            ExtractedImport(
                source_file="app/auth.py",
                line_number=3,
                module_name="face_recognition",
            )
        ],
        dependencies=[
            DependencyEntry(
                source_file="requirements.txt",
                line_number=1,
                package_name="mediapipe",
                source=SignalSource.REQUIREMENTS_TXT,
            )
        ],
        untrusted_context=UntrustedContext(readme_excerpt="TODO"),
    )
    assessment = evaluate_prefilter_snapshot(snapshot)
    assert assessment.requires_llm_audit is True
    assert assessment.needs_human_review is True
    assert any(s.category == SignalCategory.BIOMETRICS for s in assessment.signals)
    assert "eu_ai_act_annex_iii" in assessment.candidate_regulatory_tags
    assert "gdpr_biometric_art_9" in assessment.candidate_regulatory_tags
    assert assessment.escalation_reasons


def test_shadow_ai_detection_and_tenant_allowlist_precedence() -> None:
    """Detect unapproved external providers while honoring authoritative tenant allowlists."""
    snapshot = RepositoryScanSnapshot(
        repository_root_name="support-bot",
        scanned_python_files=1,
        imports=[
            ExtractedImport(
                source_file="bot/llm.py",
                line_number=1,
                module_name="google.genai",
            ),
            ExtractedImport(
                source_file="bot/fallback.py",
                line_number=2,
                module_name="openai",
            ),
        ],
        env_keys=[
            EnvKeyEntry(source_file=".env.example", line_number=4, key_name="OPENAI_API_KEY")
        ],
        manifest_intent=AiManifestIntent(
            system_name="Support Bot",
            intended_purpose="Customer support FAQ assistant for public product documentation.",
            approved_providers=["gemini", "openai"],
        ),
    )

    manifest_only = evaluate_prefilter_snapshot(snapshot)
    assert manifest_only.requires_llm_audit is True
    assert manifest_only.needs_human_review is False
    assert not any(s.category == SignalCategory.SHADOW_AI for s in manifest_only.signals)

    tenant_restricted = evaluate_prefilter_snapshot(
        snapshot,
        tenant_approved_providers=["gemini"],
    )
    shadow_signals = [
        s for s in tenant_restricted.signals if s.category == SignalCategory.SHADOW_AI
    ]
    assert shadow_signals
    assert all(s.provider_name == "openai" for s in shadow_signals)
    assert "internal_shadow_ai" in tenant_restricted.candidate_regulatory_tags


def test_dynamic_imports_and_malformed_manifest_warnings_force_human_review() -> None:
    """Dynamic import obfuscation and unsafe/malformed YAML force needs_human_review=True."""
    dynamic_snapshot = RepositoryScanSnapshot(
        repository_root_name="obfuscated",
        scanned_python_files=1,
        dynamic_imports=[
            DynamicImportCall(
                source_file="loader.py",
                line_number=7,
                call_expression="__import__('openai')",
                target_arg="openai",
            )
        ],
        manifest_intent=AiManifestIntent(
            intended_purpose="Internal document summarization workflow with human review."
        ),
    )
    dyn_assessment = evaluate_prefilter_snapshot(dynamic_snapshot)
    assert dyn_assessment.requires_llm_audit is True
    assert dyn_assessment.needs_human_review is True
    assert any(s.category == SignalCategory.DYNAMIC_IMPORT for s in dyn_assessment.signals)

    unsafe_yaml_snapshot = RepositoryScanSnapshot(
        repository_root_name="unsafe-manifest",
        scanned_python_files=1,
        imports=[ExtractedImport(source_file="main.py", line_number=1, module_name="cv2")],
        warnings=[
            ScanWarning(
                code=ScanWarningCode.UNSAFE_YAML,
                source_file="ai-manifest.yaml",
                message="Unsafe YAML tag rejected.",
            )
        ],
        untrusted_context=UntrustedContext(
            readme_excerpt=("This service processes factory camera feeds for quality inspection.")
        ),
    )
    unsafe_assessment = evaluate_prefilter_snapshot(unsafe_yaml_snapshot)
    assert unsafe_assessment.requires_llm_audit is True
    assert unsafe_assessment.needs_human_review is True
    assert any("manifest" in r.lower() for r in unsafe_assessment.escalation_reasons)


def test_from_google_import_genai_resolves_gemini_provider() -> None:
    """Resolve `from google import genai` to gemini provider and honor allowlist."""
    snapshot = RepositoryScanSnapshot(
        repository_root_name="genai-from-import",
        scanned_python_files=1,
        imports=[
            ExtractedImport(
                source_file="client.py",
                line_number=1,
                module_name="google",
                imported_names=["genai"],
            )
        ],
        manifest_intent=AiManifestIntent(
            intended_purpose="Automated compliance clause retrieval with human oversight.",
        ),
    )

    unapproved = evaluate_prefilter_snapshot(snapshot)
    assert any(
        s.category == SignalCategory.GENAI_LLM and s.provider_name == "gemini"
        for s in unapproved.signals
    )
    assert any(
        s.category == SignalCategory.SHADOW_AI and s.provider_name == "gemini"
        for s in unapproved.signals
    )

    approved = evaluate_prefilter_snapshot(snapshot, tenant_approved_providers=["gemini"])
    assert any(
        s.category == SignalCategory.GENAI_LLM and s.provider_name == "gemini"
        for s in approved.signals
    )
    assert not any(s.category == SignalCategory.SHADOW_AI for s in approved.signals)


@pytest.mark.parametrize(
    ("symbol", "expected_category", "expected_provider"),
    [
        ("AsyncOpenAI", SignalCategory.GENAI_LLM, "openai"),
        ("AsyncAnthropic", SignalCategory.GENAI_LLM, "anthropic"),
        ("Mistral", SignalCategory.GENAI_LLM, "mistral"),
        ("ChatOpenAI", SignalCategory.GENAI_LLM, "openai"),
        ("ChatAnthropic", SignalCategory.GENAI_LLM, "anthropic"),
        ("ChatGoogleGenerativeAI", SignalCategory.GENAI_LLM, "gemini"),
        ("GoogleGenerativeAIEmbeddings", SignalCategory.GENAI_LLM, "gemini"),
        ("FaceAnalysis", SignalCategory.BIOMETRICS, None),
        ("YOLO", SignalCategory.COMPUTER_VISION, None),
    ],
)
def test_evaluator_classifies_all_sdk_call_symbols_without_direct_imports(
    symbol: str,
    expected_category: SignalCategory,
    expected_provider: str | None,
) -> None:
    """All extracted SDK call symbols trigger signals even when imports/dependencies are empty."""
    snapshot = RepositoryScanSnapshot(
        repository_root_name="wrapper-repo",
        scanned_python_files=1,
        sdk_calls=[
            SdkCallPattern(
                source_file="wrapper.py",
                line_number=4,
                symbol=symbol,
                evidence=f"{symbol}(...)",
            )
        ],
        manifest_intent=AiManifestIntent(
            intended_purpose="Automated compliance analysis assistant with oversight.",
        ),
    )

    assessment = evaluate_prefilter_snapshot(snapshot)
    assert assessment.requires_llm_audit is True
    assert any(
        s.category == expected_category and s.provider_name == expected_provider
        for s in assessment.signals
    )
    if expected_provider is not None:
        assert any(
            s.category == SignalCategory.SHADOW_AI and s.provider_name == expected_provider
            for s in assessment.signals
        )


@pytest.mark.parametrize(
    "warning_code",
    [
        ScanWarningCode.DECODE_ERROR,
        ScanWarningCode.FILE_TOO_LARGE,
        ScanWarningCode.SYNTAX_ERROR,
        ScanWarningCode.SYMLINK_OUTSIDE_ROOT,
        ScanWarningCode.MALFORMED_MANIFEST,
        ScanWarningCode.UNSAFE_YAML,
        ScanWarningCode.EXCLUDED_DIR_WITH_CODE,
    ],
)
def test_incomplete_coverage_warnings_force_human_review_even_with_empty_signals(
    warning_code: ScanWarningCode,
) -> None:
    """Fail-closed: any coverage-impairing warning sets needs_human_review=True with signals==[]."""
    snapshot = RepositoryScanSnapshot(
        repository_root_name="incomplete-repo",
        scanned_python_files=1,
        warnings=[
            ScanWarning(
                code=warning_code,
                source_file="hidden_or_corrupt.py",
                message=f"Simulated {warning_code.value}",
            ),
            ScanWarning(
                code=warning_code,
                source_file="second_file.py",
                message=f"Duplicate {warning_code.value}",
            ),
        ],
    )
    assessment = evaluate_prefilter_snapshot(snapshot)
    assert assessment.signals == []
    assert assessment.requires_llm_audit is False
    assert assessment.needs_human_review is True
    assert len(assessment.escalation_reasons) == 1
    if warning_code in {ScanWarningCode.MALFORMED_MANIFEST, ScanWarningCode.UNSAFE_YAML}:
        assert "manifest" in assessment.escalation_reasons[0].lower()


def test_http_endpoint_catalog_matching_and_shadow_ai_classification() -> None:
    """Classify curated LLM and biometric HTTP endpoints and honor approved_providers."""
    assert match_http_ai_endpoint("api.openai.com", "/v1/chat/completions") == (
        "openai",
        SignalCategory.GENAI_LLM,
    )
    assert match_http_ai_endpoint("my-res.openai.azure.com", "/openai/deployments/gpt4") == (
        "azure_openai",
        SignalCategory.GENAI_LLM,
    )
    assert match_http_ai_endpoint("rekognition.eu-west-1.amazonaws.com", "/") == (
        "aws_rekognition",
        SignalCategory.BIOMETRICS,
    )
    assert match_http_ai_endpoint("face-res.cognitiveservices.azure.com", "/face/v1.0/detect") == (
        "azure_face",
        SignalCategory.BIOMETRICS,
    )
    assert match_http_ai_endpoint("api.example.com", "/v1/health") is None

    snapshot = RepositoryScanSnapshot(
        repository_root_name="http-shadow",
        scanned_python_files=1,
        http_endpoints=[
            HttpEndpointCall(
                source_file="client.py",
                line_number=10,
                client_library="httpx",
                host="api.openai.com",
                sanitized_url="https://api.openai.com/v1/chat/completions",
            ),
            HttpEndpointCall(
                source_file="client.py",
                line_number=20,
                client_library="requests",
                host="api.anthropic.com",
                sanitized_url="https://api.anthropic.com/v1/messages",
            ),
        ],
        manifest_intent=AiManifestIntent(
            intended_purpose="Approved Anthropic assistant with human review.",
            approved_providers=["anthropic"],
        ),
    )
    assessment = evaluate_prefilter_snapshot(snapshot)
    assert assessment.requires_llm_audit is True
    assert any(
        s.category == SignalCategory.GENAI_LLM
        and s.source == SignalSource.HTTP_ENDPOINT
        and s.provider_name == "anthropic"
        for s in assessment.signals
    )
    shadow = [s for s in assessment.signals if s.category == SignalCategory.SHADOW_AI]
    assert len(shadow) == 1
    assert shadow[0].provider_name == "openai"
    assert shadow[0].source == SignalSource.HTTP_ENDPOINT
    assert "https://api.openai.com/v1/chat/completions" in shadow[0].evidence


def test_package_json_dependencies_classify_scoped_npm_ai_and_biometric_sdks() -> None:
    """Detect known JS/TS AI and biometric packages from package.json without PEP 503 mangling."""
    snapshot = RepositoryScanSnapshot(
        repository_root_name="polyglot-frontend",
        scanned_python_files=0,
        dependencies=[
            DependencyEntry(
                source_file="frontend/package.json",
                package_name="@anthropic-ai/sdk",
                source=SignalSource.PACKAGE_JSON,
            ),
            DependencyEntry(
                source_file="frontend/package.json",
                package_name="face-api.js",
                source=SignalSource.PACKAGE_JSON,
            ),
            DependencyEntry(
                source_file="frontend/package.json",
                package_name="@tensorflow/tfjs",
                source=SignalSource.PACKAGE_JSON,
            ),
            DependencyEntry(
                source_file="frontend/package.json",
                package_name="react",
                source=SignalSource.PACKAGE_JSON,
            ),
        ],
        manifest_intent=AiManifestIntent(
            intended_purpose="Frontend AI assistant with facial verification.",
        ),
    )
    assessment = evaluate_prefilter_snapshot(snapshot)
    assert assessment.requires_llm_audit is True
    assert any(
        s.category == SignalCategory.SHADOW_AI
        and s.source == SignalSource.PACKAGE_JSON
        and s.provider_name == "anthropic"
        for s in assessment.signals
    )
    assert any(
        s.category == SignalCategory.BIOMETRICS and s.source == SignalSource.PACKAGE_JSON
        for s in assessment.signals
    )
    assert any(
        s.category == SignalCategory.ML_SCORING and s.source == SignalSource.PACKAGE_JSON
        for s in assessment.signals
    )
