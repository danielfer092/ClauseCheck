"""Pure zero-cost deterministic rule engine for repository pre-filtering."""

from __future__ import annotations

from collections.abc import Sequence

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


def _normalize_identifier(raw: str) -> str:
    return raw.strip().lower().replace("-", "_")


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
                _append_unique_signal(
                    signals,
                    seen_signals,
                    PrefilterSignal(
                        category=SignalCategory.GENAI_LLM,
                        source=SignalSource.PYTHON_AST,
                        source_file=imp.source_file,
                        line_number=imp.line_number,
                        evidence=evidence_text,
                        provider_name=provider,
                        regulatory_tags=list(_CATEGORY_TAGS[SignalCategory.GENAI_LLM]),
                    ),
                )
                if provider not in approved_providers:
                    _append_unique_signal(
                        signals,
                        seen_signals,
                        PrefilterSignal(
                            category=SignalCategory.SHADOW_AI,
                            source=SignalSource.PYTHON_AST,
                            source_file=imp.source_file,
                            line_number=imp.line_number,
                            evidence=f"Unapproved AI provider SDK import: {evidence_text}",
                            provider_name=provider,
                            regulatory_tags=list(_CATEGORY_TAGS[SignalCategory.SHADOW_AI]),
                        ),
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
            _append_unique_signal(
                signals,
                seen_signals,
                PrefilterSignal(
                    category=SignalCategory.GENAI_LLM,
                    source=SignalSource.PYTHON_AST,
                    source_file=sdk_call.source_file,
                    line_number=sdk_call.line_number,
                    evidence=sdk_call.evidence,
                    provider_name=provider,
                    regulatory_tags=list(_CATEGORY_TAGS[SignalCategory.GENAI_LLM]),
                ),
            )
            if provider not in approved_providers:
                _append_unique_signal(
                    signals,
                    seen_signals,
                    PrefilterSignal(
                        category=SignalCategory.SHADOW_AI,
                        source=SignalSource.PYTHON_AST,
                        source_file=sdk_call.source_file,
                        line_number=sdk_call.line_number,
                        evidence=f"Unapproved AI provider call: {sdk_call.evidence}",
                        provider_name=provider,
                        regulatory_tags=list(_CATEGORY_TAGS[SignalCategory.SHADOW_AI]),
                    ),
                )

    for dep in snapshot.dependencies:
        category = _match_capability_category(dep.package_name)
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

        provider = _match_provider(dep.package_name)
        if provider is not None:
            _append_unique_signal(
                signals,
                seen_signals,
                PrefilterSignal(
                    category=SignalCategory.GENAI_LLM,
                    source=dep.source,
                    source_file=dep.source_file,
                    line_number=dep.line_number,
                    evidence=f"dependency {dep.package_name}",
                    provider_name=provider,
                    regulatory_tags=list(_CATEGORY_TAGS[SignalCategory.GENAI_LLM]),
                ),
            )
            if provider not in approved_providers:
                _append_unique_signal(
                    signals,
                    seen_signals,
                    PrefilterSignal(
                        category=SignalCategory.SHADOW_AI,
                        source=dep.source,
                        source_file=dep.source_file,
                        line_number=dep.line_number,
                        evidence=f"Unapproved AI provider dependency: {dep.package_name}",
                        provider_name=provider,
                        regulatory_tags=list(_CATEGORY_TAGS[SignalCategory.SHADOW_AI]),
                    ),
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
        has_intended_purpose = (
            snapshot.manifest_intent is not None
            and bool((snapshot.manifest_intent.intended_purpose or "").strip())
        )
        readme_non_ws = len("".join((snapshot.untrusted_context.readme_excerpt or "").split()))
        if not has_intended_purpose and readme_non_ws < 40:
            escalation_reasons.append(
                "AI/high-risk signals detected without sufficient functional intent context "
                "(missing ai-manifest.yaml intended_purpose and substantive README.md)."
            )

        if any(
            warning.code in {ScanWarningCode.MALFORMED_MANIFEST, ScanWarningCode.UNSAFE_YAML}
            for warning in snapshot.warnings
        ):
            escalation_reasons.append(
                "Manifest parsing failed or contained unsafe YAML; human review of AI intent "
                "is required."
            )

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
