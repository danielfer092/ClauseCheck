"""Pure zero-cost deterministic rule engine for repository pre-filtering."""

from __future__ import annotations

from collections.abc import Sequence
from urllib.parse import urlsplit

from domain.entities.prefilter import (
    PrefilterAssessment,
    PrefilterSignal,
    RepositoryScanSnapshot,
    ScanWarningCode,
    SignalCategory,
    SignalSource,
)

_BIOMETRICS_PACKAGES: frozenset[str] = frozenset(
    {
        "face_recognition",
        "deepface",
        "insightface",
        "mediapipe",
        "dlib",
        "facenet_pytorch",
        "fer",
    }
)

_COMPUTER_VISION_PACKAGES: frozenset[str] = frozenset(
    {
        "cv2",
        "opencv_python",
        "opencv_python_headless",
        "ultralytics",
        "detectron2",
        "mmdet",
    }
)

_ML_SCORING_PACKAGES: frozenset[str] = frozenset(
    {
        "sklearn",
        "scikit_learn",
        "xgboost",
        "lightgbm",
        "catboost",
        "torch",
        "tensorflow",
        "keras",
        "transformers",
        "spacy",
    }
)

_PROVIDER_MODULE_MAP: dict[str, str] = {
    "openai": "openai",
    "langchain_openai": "openai",
    "anthropic": "anthropic",
    "langchain_anthropic": "anthropic",
    "google.genai": "gemini",
    "google.generativeai": "gemini",
    "langchain_google_genai": "gemini",
    "google_genai": "gemini",
    "google_generativeai": "gemini",
    "groq": "groq",
    "langchain_groq": "groq",
    "mistralai": "mistral",
    "cohere": "cohere",
    "deepseek": "deepseek",
    "replicate": "replicate",
    "litellm": "litellm",
    "huggingface_hub": "huggingface",
}

_ENV_KEY_PROVIDER_MAP: dict[str, str] = {
    "OPENAI_API_KEY": "openai",
    "ANTHROPIC_API_KEY": "anthropic",
    "GOOGLE_API_KEY": "gemini",
    "GEMINI_API_KEY": "gemini",
    "GROQ_API_KEY": "groq",
    "MISTRAL_API_KEY": "mistral",
    "COHERE_API_KEY": "cohere",
    "DEEPSEEK_API_KEY": "deepseek",
    "REPLICATE_API_TOKEN": "replicate",
    "HF_TOKEN": "huggingface",
    "HUGGINGFACEHUB_API_TOKEN": "huggingface",
    "AZURE_OPENAI_API_KEY": "azure_openai",
}

_CATEGORY_TAGS: dict[SignalCategory, tuple[str, ...]] = {
    SignalCategory.BIOMETRICS: (
        "eu_ai_act_prohibited_biometrics",
        "eu_ai_act_annex_iii",
        "gdpr_biometric_art_9",
    ),
    SignalCategory.COMPUTER_VISION: ("eu_ai_act_annex_iii",),
    SignalCategory.ML_SCORING: ("eu_ai_act_annex_iii", "gdpr_automated_decision"),
    SignalCategory.GENAI_LLM: ("eu_ai_act_transparency", "internal_genai_usage"),
    SignalCategory.SHADOW_AI: ("internal_shadow_ai",),
    SignalCategory.DYNAMIC_IMPORT: ("dynamic_import_obfuscation",),
}

_ANNEX_III_KEYWORDS: tuple[str, ...] = (
    "biometric",
    "recruitment",
    "hiring",
    "employment",
    "credit",
    "scoring",
    "education",
    "law enforcement",
    "critical infrastructure",
    "migration",
)

_SDK_SYMBOL_CAPABILITY_MAP: dict[str, SignalCategory] = {
    "face_recognition": SignalCategory.BIOMETRICS,
    "deepface": SignalCategory.BIOMETRICS,
    "faceanalysis": SignalCategory.BIOMETRICS,
    "yolo": SignalCategory.COMPUTER_VISION,
}

_SDK_SYMBOL_PROVIDER_MAP: dict[str, str] = {
    "openai": "openai",
    "asyncopenai": "openai",
    "chatopenai": "openai",
    "anthropic": "anthropic",
    "asyncanthropic": "anthropic",
    "chatanthropic": "anthropic",
    "groq": "groq",
    "mistral": "mistral",
    "chatgooglegenerativeai": "gemini",
    "googlegenerativeaiembeddings": "gemini",
}

_NPM_PROVIDER_MAP: dict[str, str] = {
    "openai": "openai",
    "@ai-sdk/openai": "openai",
    "@langchain/openai": "openai",
    "@azure/openai": "azure_openai",
    "@anthropic-ai/sdk": "anthropic",
    "@ai-sdk/anthropic": "anthropic",
    "@langchain/anthropic": "anthropic",
    "@google/genai": "gemini",
    "@google/generative-ai": "gemini",
    "@ai-sdk/google": "gemini",
    "@langchain/google-genai": "gemini",
    "groq-sdk": "groq",
    "@mistralai/mistralai": "mistral",
    "cohere-ai": "cohere",
    "replicate": "replicate",
    "@huggingface/inference": "huggingface",
}

_NPM_BIOMETRICS_PACKAGES: frozenset[str] = frozenset(
    {
        "face-api.js",
        "@vladmandic/face-api",
        "@mediapipe/face_detection",
        "@mediapipe/face_mesh",
    }
)

_NPM_COMPUTER_VISION_PACKAGES: frozenset[str] = frozenset(
    {
        "@mediapipe/tasks-vision",
        "@techstark/opencv-js",
        "opencv4nodejs",
    }
)

_NPM_ML_SCORING_PACKAGES: frozenset[str] = frozenset(
    {
        "@tensorflow/tfjs",
        "@tensorflow/tfjs-node",
        "onnxruntime-node",
        "onnxruntime-web",
    }
)

_HTTP_HOST_PROVIDER_MAP: dict[str, tuple[str, SignalCategory]] = {
    "api.openai.com": ("openai", SignalCategory.GENAI_LLM),
    "api.anthropic.com": ("anthropic", SignalCategory.GENAI_LLM),
    "generativelanguage.googleapis.com": ("gemini", SignalCategory.GENAI_LLM),
    "api.groq.com": ("groq", SignalCategory.GENAI_LLM),
    "api.mistral.ai": ("mistral", SignalCategory.GENAI_LLM),
    "api.cohere.com": ("cohere", SignalCategory.GENAI_LLM),
    "api.cohere.ai": ("cohere", SignalCategory.GENAI_LLM),
    "api.deepseek.com": ("deepseek", SignalCategory.GENAI_LLM),
    "api.replicate.com": ("replicate", SignalCategory.GENAI_LLM),
    "api-inference.huggingface.co": ("huggingface", SignalCategory.GENAI_LLM),
    "router.huggingface.co": ("huggingface", SignalCategory.GENAI_LLM),
    "api-us.faceplusplus.com": ("faceplusplus", SignalCategory.BIOMETRICS),
    "api-cn.faceplusplus.com": ("faceplusplus", SignalCategory.BIOMETRICS),
}

_COVERAGE_WARNING_GROUPS: tuple[tuple[frozenset[ScanWarningCode], str], ...] = (
    (
        frozenset({ScanWarningCode.MALFORMED_MANIFEST, ScanWarningCode.UNSAFE_YAML}),
        "Manifest parsing failed or contained unsafe YAML; human review of AI intent is required.",
    ),
    (
        frozenset({ScanWarningCode.DECODE_ERROR}),
        "One or more source or manifest files could not be decoded; "
        "static scan coverage is incomplete.",
    ),
    (
        frozenset({ScanWarningCode.FILE_TOO_LARGE}),
        "One or more files exceeded the static scan size limit and were skipped; "
        "coverage is incomplete.",
    ),
    (
        frozenset({ScanWarningCode.SYNTAX_ERROR}),
        "One or more Python files failed AST parsing; static scan coverage is incomplete.",
    ),
    (
        frozenset({ScanWarningCode.SYMLINK_OUTSIDE_ROOT}),
        "One or more symlinks resolved outside the repository root and were skipped; "
        "coverage is incomplete.",
    ),
    (
        frozenset({ScanWarningCode.EXCLUDED_DIR_WITH_CODE}),
        "One or more excluded directories contained Python source files and were skipped; "
        "coverage is incomplete.",
    ),
)


def _normalize_identifier(raw: str) -> str:
    return raw.strip().lower().replace("-", "_")


def _normalize_npm_package(raw: str) -> str:
    return raw.strip().lower()


def match_http_ai_endpoint(host: str, path: str = "") -> tuple[str, SignalCategory] | None:
    """Match a lowercase hostname and path against curated external AI/biometric endpoints."""
    clean_host = host.strip().lower()
    if not clean_host:
        return None
    if clean_host in _HTTP_HOST_PROVIDER_MAP:
        return _HTTP_HOST_PROVIDER_MAP[clean_host]
    if clean_host.endswith(".openai.azure.com"):
        return ("azure_openai", SignalCategory.GENAI_LLM)
    if clean_host.startswith("rekognition.") and clean_host.endswith(".amazonaws.com"):
        return ("aws_rekognition", SignalCategory.BIOMETRICS)
    if clean_host.endswith(".cognitiveservices.azure.com") and "/face/" in path.lower():
        return ("azure_face", SignalCategory.BIOMETRICS)
    return None


def _match_npm_capability_category(package_name: str) -> SignalCategory | None:
    normalized = _normalize_npm_package(package_name)
    if normalized in _NPM_BIOMETRICS_PACKAGES:
        return SignalCategory.BIOMETRICS
    if normalized in _NPM_COMPUTER_VISION_PACKAGES:
        return SignalCategory.COMPUTER_VISION
    if normalized in _NPM_ML_SCORING_PACKAGES:
        return SignalCategory.ML_SCORING
    return None


def _match_provider(module_or_pkg: str) -> str | None:
    normalized = _normalize_identifier(module_or_pkg)
    if normalized in _PROVIDER_MODULE_MAP:
        return _PROVIDER_MODULE_MAP[normalized]
    for prefix, provider in _PROVIDER_MODULE_MAP.items():
        if normalized.startswith(f"{prefix}."):
            return provider
    top_level = normalized.split(".", maxsplit=1)[0]
    return _PROVIDER_MODULE_MAP.get(top_level)


def _match_capability_category(module_or_pkg: str) -> SignalCategory | None:
    normalized = _normalize_identifier(module_or_pkg)
    top_level = normalized.split(".", maxsplit=1)[0]
    for candidate in (normalized, top_level):
        if candidate in _BIOMETRICS_PACKAGES:
            return SignalCategory.BIOMETRICS
        if candidate in _COMPUTER_VISION_PACKAGES:
            return SignalCategory.COMPUTER_VISION
        if candidate in _ML_SCORING_PACKAGES:
            return SignalCategory.ML_SCORING
    return None


def _resolve_approved_providers(
    snapshot: RepositoryScanSnapshot,
    tenant_approved_providers: Sequence[str] | None,
) -> set[str]:
    if tenant_approved_providers is not None:
        return {p.strip().lower() for p in tenant_approved_providers if p.strip()}
    if snapshot.manifest_intent is not None:
        return {p.strip().lower() for p in snapshot.manifest_intent.approved_providers if p.strip()}
    return set()


def _append_unique_signal(
    signals: list[PrefilterSignal],
    seen: set[tuple[SignalCategory, SignalSource, str, int | None, str]],
    signal: PrefilterSignal,
) -> None:
    key = (
        signal.category,
        signal.source,
        signal.source_file,
        signal.line_number,
        signal.evidence,
    )
    if key not in seen:
        seen.add(key)
        signals.append(signal)


def _emit_provider_and_shadow_signals(
    signals: list[PrefilterSignal],
    seen_signals: set[tuple[SignalCategory, SignalSource, str, int | None, str]],
    *,
    category: SignalCategory,
    source: SignalSource,
    source_file: str,
    line_number: int | None,
    evidence: str,
    shadow_evidence: str,
    provider: str,
    approved_providers: set[str],
) -> None:
    _append_unique_signal(
        signals,
        seen_signals,
        PrefilterSignal(
            category=category,
            source=source,
            source_file=source_file,
            line_number=line_number,
            evidence=evidence,
            provider_name=provider,
            regulatory_tags=list(_CATEGORY_TAGS[category]),
        ),
    )
    if provider not in approved_providers:
        _append_unique_signal(
            signals,
            seen_signals,
            PrefilterSignal(
                category=SignalCategory.SHADOW_AI,
                source=source,
                source_file=source_file,
                line_number=line_number,
                evidence=shadow_evidence,
                provider_name=provider,
                regulatory_tags=list(_CATEGORY_TAGS[SignalCategory.SHADOW_AI]),
            ),
        )


def evaluate_prefilter_snapshot(
    snapshot: RepositoryScanSnapshot,
    *,
    tenant_approved_providers: Sequence[str] | None = None,
) -> PrefilterAssessment:
    """Evaluate a RepositoryScanSnapshot into a deterministic zero-cost PrefilterAssessment."""
    approved_providers = _resolve_approved_providers(snapshot, tenant_approved_providers)
    signals: list[PrefilterSignal] = []
    seen_signals: set[tuple[SignalCategory, SignalSource, str, int | None, str]] = set()

    for imp in snapshot.imports:
        candidate_targets: list[tuple[str, str]] = [(imp.module_name, f"import {imp.module_name}")]
        for imported_name in imp.imported_names:
            candidate_targets.append(
                (
                    f"{imp.module_name}.{imported_name}",
                    f"from {imp.module_name} import {imported_name}",
                )
            )

        for target_module, evidence_text in candidate_targets:
            category = _match_capability_category(target_module)
            if category is not None:
                _append_unique_signal(
                    signals,
                    seen_signals,
                    PrefilterSignal(
                        category=category,
                        source=SignalSource.PYTHON_AST,
                        source_file=imp.source_file,
                        line_number=imp.line_number,
                        evidence=evidence_text,
                        regulatory_tags=list(_CATEGORY_TAGS[category]),
                    ),
                )

            provider = _match_provider(target_module)
            if provider is not None:
                _emit_provider_and_shadow_signals(
                    signals,
                    seen_signals,
                    category=SignalCategory.GENAI_LLM,
                    source=SignalSource.PYTHON_AST,
                    source_file=imp.source_file,
                    line_number=imp.line_number,
                    evidence=evidence_text,
                    shadow_evidence=f"Unapproved AI provider SDK import: {evidence_text}",
                    provider=provider,
                    approved_providers=approved_providers,
                )

    for sdk_call in snapshot.sdk_calls:
        norm_symbol = _normalize_identifier(sdk_call.symbol)
        category = _SDK_SYMBOL_CAPABILITY_MAP.get(norm_symbol) or _match_capability_category(
            sdk_call.symbol
        )
        provider = _SDK_SYMBOL_PROVIDER_MAP.get(norm_symbol) or _match_provider(sdk_call.symbol)
        if category is not None:
            _append_unique_signal(
                signals,
                seen_signals,
                PrefilterSignal(
                    category=category,
                    source=SignalSource.PYTHON_AST,
                    source_file=sdk_call.source_file,
                    line_number=sdk_call.line_number,
                    evidence=sdk_call.evidence,
                    regulatory_tags=list(_CATEGORY_TAGS[category]),
                ),
            )
        elif provider is not None:
            _emit_provider_and_shadow_signals(
                signals,
                seen_signals,
                category=SignalCategory.GENAI_LLM,
                source=SignalSource.PYTHON_AST,
                source_file=sdk_call.source_file,
                line_number=sdk_call.line_number,
                evidence=sdk_call.evidence,
                shadow_evidence=f"Unapproved AI provider call: {sdk_call.evidence}",
                provider=provider,
                approved_providers=approved_providers,
            )

    for dep in snapshot.dependencies:
        if dep.source == SignalSource.PACKAGE_JSON:
            norm_npm = _normalize_npm_package(dep.package_name)
            category = _match_npm_capability_category(norm_npm)
            provider = _NPM_PROVIDER_MAP.get(norm_npm)
        else:
            category = _match_capability_category(dep.package_name)
            provider = _match_provider(dep.package_name)

        if category is not None:
            _append_unique_signal(
                signals,
                seen_signals,
                PrefilterSignal(
                    category=category,
                    source=dep.source,
                    source_file=dep.source_file,
                    line_number=dep.line_number,
                    evidence=f"dependency {dep.package_name}",
                    regulatory_tags=list(_CATEGORY_TAGS[category]),
                ),
            )

        if provider is not None:
            _emit_provider_and_shadow_signals(
                signals,
                seen_signals,
                category=SignalCategory.GENAI_LLM,
                source=dep.source,
                source_file=dep.source_file,
                line_number=dep.line_number,
                evidence=f"dependency {dep.package_name}",
                shadow_evidence=f"Unapproved AI provider dependency: {dep.package_name}",
                provider=provider,
                approved_providers=approved_providers,
            )

    for endpoint in snapshot.http_endpoints:
        url_path = urlsplit(endpoint.sanitized_url).path
        matched = match_http_ai_endpoint(endpoint.host, url_path)
        if matched is not None:
            provider, category = matched
            _emit_provider_and_shadow_signals(
                signals,
                seen_signals,
                category=category,
                source=SignalSource.HTTP_ENDPOINT,
                source_file=endpoint.source_file,
                line_number=endpoint.line_number,
                evidence=f"{endpoint.client_library} -> {endpoint.sanitized_url}",
                shadow_evidence=f"Unapproved AI provider HTTP endpoint: {endpoint.sanitized_url}",
                provider=provider,
                approved_providers=approved_providers,
            )

    for env_entry in snapshot.env_keys:
        provider = _ENV_KEY_PROVIDER_MAP.get(env_entry.key_name.strip().upper())
        if provider is not None and provider not in approved_providers:
            _append_unique_signal(
                signals,
                seen_signals,
                PrefilterSignal(
                    category=SignalCategory.SHADOW_AI,
                    source=SignalSource.ENV_TEMPLATE,
                    source_file=env_entry.source_file,
                    line_number=env_entry.line_number,
                    evidence=f"Unapproved AI provider env template key: {env_entry.key_name}",
                    provider_name=provider,
                    regulatory_tags=list(_CATEGORY_TAGS[SignalCategory.SHADOW_AI]),
                ),
            )

    for dyn in snapshot.dynamic_imports:
        target_provider = _match_provider(dyn.target_arg) if dyn.target_arg else None
        _append_unique_signal(
            signals,
            seen_signals,
            PrefilterSignal(
                category=SignalCategory.DYNAMIC_IMPORT,
                source=SignalSource.PYTHON_AST,
                source_file=dyn.source_file,
                line_number=dyn.line_number,
                evidence=dyn.call_expression,
                provider_name=target_provider,
                regulatory_tags=list(_CATEGORY_TAGS[SignalCategory.DYNAMIC_IMPORT]),
            ),
        )

    requires_llm_audit = bool(signals)
    escalation_reasons: list[str] = []

    if snapshot.dynamic_imports:
        escalation_reasons.append(
            "Dynamic import pattern detected; static resolution is incomplete."
        )

    if requires_llm_audit:
        has_intended_purpose = snapshot.manifest_intent is not None and bool(
            (snapshot.manifest_intent.intended_purpose or "").strip()
        )
        readme_non_ws = len("".join((snapshot.untrusted_context.readme_excerpt or "").split()))
        if not has_intended_purpose and readme_non_ws < 40:
            escalation_reasons.append(
                "AI/high-risk signals detected without sufficient functional intent context "
                "(missing ai-manifest.yaml intended_purpose and substantive README.md)."
            )

    warning_codes = {warning.code for warning in snapshot.warnings}
    for codes_group, reason in _COVERAGE_WARNING_GROUPS:
        if warning_codes & codes_group:
            escalation_reasons.append(reason)

    tag_set: set[str] = set()
    for signal in signals:
        tag_set.update(signal.regulatory_tags)

    if requires_llm_audit and snapshot.manifest_intent is not None:
        intent_text = " ".join(
            part
            for part in (
                snapshot.manifest_intent.domain or "",
                snapshot.manifest_intent.intended_purpose or "",
            )
            if part
        ).lower()
        if any(keyword in intent_text for keyword in _ANNEX_III_KEYWORDS):
            tag_set.add("eu_ai_act_annex_iii")

    return PrefilterAssessment(
        repository_root_name=snapshot.repository_root_name,
        scanned_python_files=snapshot.scanned_python_files,
        signals=signals,
        warnings=list(snapshot.warnings),
        untrusted_context=snapshot.untrusted_context,
        requires_llm_audit=requires_llm_audit,
        needs_human_review=bool(escalation_reasons),
        escalation_reasons=escalation_reasons,
        candidate_regulatory_tags=sorted(tag_set),
    )
