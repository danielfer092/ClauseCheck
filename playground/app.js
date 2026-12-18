"use strict";

const PRESETS = /* PRESETS_START */ {
  "clean-utility": {
    "label": "Clean Utility (€0 Short-Circuit)",
    "payload": {
      "tenant_id": "acme_corp",
      "audit_date": "2026-08-02",
      "tenant_approved_providers": ["gemini"],
      "force_llm_audit": false,
      "inline_payload": {
        "repository_name": "clean-utility-demo",
        "files": [
          {
            "path": "README.md",
            "content": "# Finance Formatter\n\nDeterministic currency formatting helpers with zero AI dependencies.\n"
          },
          {
            "path": "src/formatter.py",
            "content": "def format_eur(amount: float) -> str:\n    return f\"{amount:,.2f} EUR\"\n"
          }
        ]
      }
    }
  },
  "shadow-ai-evasion": {
    "label": "Shadow AI HTTP & package.json",
    "payload": {
      "tenant_id": "acme_corp",
      "audit_date": "2026-08-02",
      "tenant_approved_providers": ["gemini"],
      "force_llm_audit": false,
      "inline_payload": {
        "repository_name": "shadow-ai-evasion-demo",
        "files": [
          {
            "path": "package.json",
            "content": "{\n  \"name\": \"biometric-worker\",\n  \"dependencies\": {\n    \"@vladmandic/face-api\": \"^1.7.14\",\n    \"openai\": \"^4.70.0\"\n  }\n}\n"
          },
          {
            "path": "gateway.py",
            "content": "import httpx\n\ndef explain_denial(prompt: str) -> dict:\n    resp = httpx.post(\n        \"https://api.openai.com/v1/chat/completions\",\n        json={\"model\": \"gpt-4o\", \"messages\": [{\"role\": \"user\", \"content\": prompt}]},\n        timeout=5.0,\n    )\n    return resp.json()\n"
          }
        ]
      }
    }
  },
  "biometrics-obfuscation": {
    "label": "EU AI Act Biometrics & Dynamic Loader",
    "payload": {
      "tenant_id": "acme_corp",
      "audit_date": "2026-08-02",
      "tenant_approved_providers": ["gemini"],
      "force_llm_audit": false,
      "inline_payload": {
        "repository_name": "biometric-hr-screen-demo",
        "files": [
          {
            "path": "README.md",
            "content": "# Candidate Emotion Screening\n\nScreens job applicants via webcam facial emotion classification during video interviews.\n"
          },
          {
            "path": "worker.py",
            "content": "import deepface\nimport openai\n\ndef score_candidate(frame_path: str) -> dict:\n    load_fn = getattr(__builtins__, \"__import__\")\n    client = openai.OpenAI()\n    return {\"emotion\": deepface.DeepFace.analyze(frame_path), \"client\": str(client), \"loader\": str(load_fn)}\n"
          }
        ]
      }
    }
  }
} /* PRESETS_END */;

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

function validateApiBaseUrl(rawUrl) {
  const trimmed = String(rawUrl || "").trim().replace(/\/+$/, "");
  if (!trimmed) {
    throw new Error("API Base URL is required.");
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("API Base URL is not a valid URL.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("API Base URL must not contain embedded credentials.");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("API Base URL must not include query strings or hash fragments.");
  }
  const isHttps = parsed.protocol === "https:";
  const isLoopbackHttp = parsed.protocol === "http:" && LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  if (!isHttps && !isLoopbackHttp) {
    throw new Error("Non-loopback API URLs must use https://.");
  }
  return parsed.origin;
}

function getElements() {
  return {
    apiBaseUrl: document.getElementById("api-base-url"),
    apiKey: document.getElementById("api-key"),
    tenantId: document.getElementById("tenant-id"),
    auditDate: document.getElementById("audit-date"),
    approvedProviders: document.getElementById("approved-providers"),
    forceLlmAudit: document.getElementById("force-llm-audit"),
    repositoryName: document.getElementById("repository-name"),
    presetButtons: document.getElementById("preset-buttons"),
    filesList: document.getElementById("files-list"),
    addFileBtn: document.getElementById("add-file-btn"),
    healthBtn: document.getElementById("health-btn"),
    runAuditBtn: document.getElementById("run-audit-btn"),
    healthStatus: document.getElementById("health-status"),
    errorBanner: document.getElementById("error-banner"),
    emptyState: document.getElementById("empty-state"),
    resultsContainer: document.getElementById("results-container"),
    summaryCards: document.getElementById("summary-cards"),
    escalationSection: document.getElementById("escalation-section"),
    escalationList: document.getElementById("escalation-list"),
    signalsCount: document.getElementById("signals-count"),
    signalsList: document.getElementById("signals-list"),
    warningsSection: document.getElementById("warnings-section"),
    warningsCount: document.getElementById("warnings-count"),
    warningsList: document.getElementById("warnings-list"),
    findingsCount: document.getElementById("findings-count"),
    findingsList: document.getElementById("findings-list"),
  };
}

let activePresetId = "clean-utility";
let editableFiles = [];

function createTextElement(tag, text, className) {
  const el = document.createElement(tag);
  if (className) {
    el.className = className;
  }
  el.textContent = text;
  return el;
}

function renderFilesEditor() {
  const els = getElements();
  const cards = editableFiles.map((file, index) => {
    const card = document.createElement("div");
    card.className = "file-card";

    const bar = document.createElement("div");
    bar.className = "file-card-bar";

    const pathInput = document.createElement("input");
    pathInput.type = "text";
    pathInput.value = file.path;
    pathInput.placeholder = "relative/path.py";
    pathInput.addEventListener("input", (event) => {
      editableFiles[index].path = event.target.value;
    });

    const removeBtn = createTextElement("button", "Remove", "btn btn-danger");
    removeBtn.type = "button";
    removeBtn.disabled = editableFiles.length <= 1;
    removeBtn.addEventListener("click", () => {
      if (editableFiles.length > 1) {
        editableFiles.splice(index, 1);
        renderFilesEditor();
      }
    });

    bar.append(pathInput, removeBtn);

    const contentArea = document.createElement("textarea");
    contentArea.value = file.content;
    contentArea.spellcheck = false;
    contentArea.addEventListener("input", (event) => {
      editableFiles[index].content = event.target.value;
    });

    card.append(bar, contentArea);
    return card;
  });
  els.filesList.replaceChildren(...cards);
}

function renderPresetButtons() {
  const els = getElements();
  const buttons = Object.entries(PRESETS).map(([presetId, preset]) => {
    const btn = createTextElement(
      "button",
      preset.label,
      presetId === activePresetId ? "btn btn-secondary btn-preset active" : "btn btn-secondary btn-preset",
    );
    btn.type = "button";
    btn.addEventListener("click", () => loadPreset(presetId));
    return btn;
  });
  els.presetButtons.replaceChildren(...buttons);
}

function loadPreset(presetId) {
  const preset = PRESETS[presetId];
  if (!preset) {
    return;
  }
  activePresetId = presetId;
  const els = getElements();
  const p = preset.payload;
  els.tenantId.value = p.tenant_id;
  els.auditDate.value = p.audit_date;
  els.approvedProviders.value = (p.tenant_approved_providers || []).join(", ");
  els.forceLlmAudit.checked = Boolean(p.force_llm_audit);
  els.repositoryName.value = p.inline_payload.repository_name;
  editableFiles = p.inline_payload.files.map((item) => ({ path: item.path, content: item.content }));
  renderPresetButtons();
  renderFilesEditor();
}

function buildAuditRequestPayload() {
  const els = getElements();
  const tenantId = els.tenantId.value.trim();
  const auditDate = els.auditDate.value.trim();
  const providers = els.approvedProviders.value
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
  const files = editableFiles
    .map((item) => ({ path: item.path.trim(), content: item.content }))
    .filter((item) => item.path.length > 0);

  if (!tenantId) {
    throw new Error("Tenant ID is required.");
  }
  if (files.length === 0) {
    throw new Error("At least one inline file with a non-empty relative path is required.");
  }

  const payload = {
    tenant_id: tenantId,
    tenant_approved_providers: providers,
    force_llm_audit: Boolean(els.forceLlmAudit.checked),
    inline_payload: {
      repository_name: els.repositoryName.value.trim() || "playground-repo",
      files,
    },
  };
  if (auditDate) {
    payload.audit_date = auditDate;
  }
  return payload;
}

function formatErrorDetail(detail, status) {
  if (Array.isArray(detail)) {
    const parts = detail
      .map((item) => {
        if (item && typeof item === "object") {
          const loc = Array.isArray(item.loc) ? item.loc.join(".") : "";
          const msg = item.msg ? String(item.msg) : JSON.stringify(item);
          return loc ? `${loc}: ${msg}` : msg;
        }
        return String(item);
      })
      .filter((entry) => entry.length > 0);
    return parts.length > 0 ? parts.join("; ") : `HTTP ${status}`;
  }
  if (detail && typeof detail === "object") {
    try {
      return JSON.stringify(detail);
    } catch {
      return `HTTP ${status}`;
    }
  }
  if (typeof detail === "string" && detail.trim()) {
    return detail.trim();
  }
  return `HTTP ${status}`;
}

function showError(message) {
  const els = getElements();
  els.errorBanner.textContent = message;
  els.errorBanner.classList.remove("hidden");
}

function clearError() {
  const els = getElements();
  els.errorBanner.textContent = "";
  els.errorBanner.classList.add("hidden");
}

function riskBadgeClass(riskLevel) {
  const upper = String(riskLevel || "").toUpperCase();
  if (upper === "UNACCEPTABLE" || upper === "HIGH") {
    return "badge badge-danger";
  }
  if (upper === "LIMITED") {
    return "badge badge-warn";
  }
  if (upper === "MINIMAL") {
    return "badge badge-ok";
  }
  return "badge badge-neutral";
}

function createSummaryCard(label, value, badgeClass) {
  const card = document.createElement("div");
  card.className = "summary-card";
  card.appendChild(createTextElement("div", label, "summary-label"));
  const valWrap = document.createElement("div");
  valWrap.className = "summary-value";
  if (badgeClass) {
    valWrap.appendChild(createTextElement("span", value, badgeClass));
  } else {
    valWrap.textContent = value;
  }
  card.appendChild(valWrap);
  return card;
}

function renderAuditReport(report) {
  const els = getElements();
  els.emptyState.classList.add("hidden");
  els.resultsContainer.classList.remove("hidden");

  const cards = [
    createSummaryCard("Risk Level", String(report.overall_risk_level || "UNKNOWN"), riskBadgeClass(report.overall_risk_level)),
    createSummaryCard("Grounding", String(report.grounding_status || "UNKNOWN"), "badge badge-accent"),
    createSummaryCard("Short-Circuited (€0)", report.short_circuited ? "YES" : "NO", report.short_circuited ? "badge badge-ok" : "badge badge-neutral"),
    createSummaryCard("Human Review", report.needs_human_review ? "REQUIRED" : "NOT REQUIRED", report.needs_human_review ? "badge badge-warn" : "badge badge-ok"),
    createSummaryCard("Retrieved Chunks", String(report.retrieved_chunks_count ?? 0), null),
  ];
  els.summaryCards.replaceChildren(...cards);

  const reasons = Array.isArray(report.escalation_reasons) ? report.escalation_reasons : [];
  if (reasons.length > 0) {
    els.escalationSection.classList.remove("hidden");
    els.escalationList.replaceChildren(...reasons.map((r) => createTextElement("li", String(r))));
  } else {
    els.escalationSection.classList.add("hidden");
    els.escalationList.replaceChildren();
  }

  const prefilter = report.prefilter_assessment || {};
  const signals = Array.isArray(prefilter.signals) ? prefilter.signals : [];
  els.signalsCount.textContent = String(signals.length);
  if (signals.length === 0) {
    els.signalsList.replaceChildren(createTextElement("div", "No risk signals detected (€0 short-circuit eligible).", "detail-card detail-meta"));
  } else {
    const signalCards = signals.map((sig) => {
      const card = document.createElement("div");
      card.className = "detail-card";
      const head = document.createElement("div");
      head.className = "detail-card-head";
      head.appendChild(createTextElement("span", String(sig.category || "SIGNAL"), "badge badge-accent"));
      const loc = sig.line_number ? `${sig.source_file}:${sig.line_number}` : String(sig.source_file || "unknown");
      head.appendChild(createTextElement("span", `${loc} (${sig.source || "SCANNER"})`, "detail-meta"));
      card.appendChild(head);
      if (sig.evidence) {
        card.appendChild(createTextElement("div", String(sig.evidence), "detail-evidence"));
      }
      return card;
    });
    els.signalsList.replaceChildren(...signalCards);
  }

  const warnings = Array.isArray(prefilter.warnings) ? prefilter.warnings : [];
  els.warningsCount.textContent = String(warnings.length);
  if (warnings.length > 0) {
    els.warningsSection.classList.remove("hidden");
    const warningCards = warnings.map((warn) => {
      const card = document.createElement("div");
      card.className = "detail-card";
      const head = document.createElement("div");
      head.className = "detail-card-head";
      head.appendChild(createTextElement("span", String(warn.code || "WARNING"), "badge badge-warn"));
      head.appendChild(createTextElement("span", String(warn.source_file || "repository"), "detail-meta"));
      card.appendChild(head);
      card.appendChild(createTextElement("p", String(warn.message || ""), "detail-text"));
      return card;
    });
    els.warningsList.replaceChildren(...warningCards);
  } else {
    els.warningsSection.classList.add("hidden");
    els.warningsList.replaceChildren();
  }

  const findings = Array.isArray(report.findings) ? report.findings : [];
  els.findingsCount.textContent = String(findings.length);
  if (findings.length === 0) {
    els.findingsList.replaceChildren(createTextElement("div", "No grounded violations reported.", "detail-card detail-meta"));
  } else {
    const findingCards = findings.map((finding) => {
      const card = document.createElement("div");
      card.className = "detail-card";
      const head = document.createElement("div");
      head.className = "detail-card-head";
      head.appendChild(createTextElement("span", String(finding.risk_level || "INFO"), riskBadgeClass(finding.risk_level)));
      const loc = finding.line_number ? `${finding.source_file}:${finding.line_number}` : String(finding.source_file || "unknown");
      head.appendChild(
        createTextElement(
          "span",
          `${finding.violated_clause_ref || ""} · ${loc} · ${finding.citation_verified ? "Verified" : "Unverified"}`,
          "detail-meta",
        ),
      );
      card.appendChild(head);
      if (finding.evidence) {
        card.appendChild(createTextElement("div", String(finding.evidence), "detail-evidence"));
      }
      if (finding.explanation) {
        card.appendChild(createTextElement("p", String(finding.explanation), "detail-text"));
      }
      if (finding.chunk_id || finding.version_date) {
        card.appendChild(
          createTextElement(
            "div",
            `chunk_id=${finding.chunk_id || "n/a"} | version_date=${finding.version_date || "n/a"}`,
            "detail-meta",
          ),
        );
      }
      return card;
    });
    els.findingsList.replaceChildren(...findingCards);
  }
}

async function handleHealthCheck() {
  const els = getElements();
  clearError();
  els.healthStatus.classList.remove("hidden");
  els.healthStatus.classList.add("loading");
  els.healthStatus.textContent = "Checking /health (cold start on free tier may take up to ~50 s)...";
  els.healthBtn.disabled = true;

  try {
    const baseUrl = validateApiBaseUrl(els.apiBaseUrl.value);
    const resp = await fetch(`${baseUrl}/health`, { method: "GET" });
    if (!resp.ok) {
      throw new Error(`Health check failed with HTTP ${resp.status}.`);
    }
    const body = await resp.json();
    els.healthStatus.classList.remove("loading");
    els.healthStatus.textContent = `Service online: ${body.service || "clausecheck"} (${body.status || "ok"})`;
  } catch (err) {
    els.healthStatus.classList.add("hidden");
    showError(err instanceof Error ? err.message : "Failed to reach /health.");
  } finally {
    els.healthBtn.disabled = false;
  }
}

async function handleRunAudit() {
  const els = getElements();
  clearError();
  const apiKey = els.apiKey.value.trim();
  if (!apiKey) {
    showError("Please enter an X-API-Key to call POST /api/v1/audit.");
    return;
  }

  let baseUrl;
  let bodyPayload;
  try {
    baseUrl = validateApiBaseUrl(els.apiBaseUrl.value);
    bodyPayload = buildAuditRequestPayload();
  } catch (err) {
    showError(err instanceof Error ? err.message : "Invalid request configuration.");
    return;
  }

  els.runAuditBtn.disabled = true;
  els.runAuditBtn.textContent = "Auditing...";

  try {
    const resp = await fetch(`${baseUrl}/api/v1/audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": apiKey,
      },
      body: JSON.stringify(bodyPayload),
    });

    const rawText = await resp.text();
    let parsed = null;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      parsed = null;
    }

    if (!resp.ok) {
      const detail = formatErrorDetail(parsed ? parsed.detail : null, resp.status);
      showError(`Audit rejected (${resp.status}): ${detail}`);
      return;
    }
    if (!parsed || typeof parsed !== "object") {
      showError("Unexpected non-JSON response from API.");
      return;
    }
    renderAuditReport(parsed);
  } catch (err) {
    showError(
      err instanceof Error
        ? `Network/CORS error: ${err.message}`
        : "Failed to execute audit request.",
    );
  } finally {
    els.runAuditBtn.disabled = false;
    els.runAuditBtn.textContent = "Run Compliance Audit";
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const els = getElements();
  els.healthBtn.addEventListener("click", handleHealthCheck);
  els.runAuditBtn.addEventListener("click", handleRunAudit);
  els.addFileBtn.addEventListener("click", () => {
    editableFiles.push({ path: "src/module.py", content: "" });
    renderFilesEditor();
  });
  loadPreset("clean-utility");
});
