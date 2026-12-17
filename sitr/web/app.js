"use strict";
/* Sitr — Offline Privacy Vault UI.
   Talks only to the local Sitr service (same origin). No external requests.
   All user text is rendered with textContent; innerHTML is never used. */

const $ = (id) => document.getElementById(id);

const els = {
  healthDot: $("health-dot"),
  healthText: $("health-text"),
  themeToggle: $("theme-toggle"),
  themeLabel: $("theme-toggle-label"),
  input: $("input-text"),
  charCount: $("char-count"),
  fileInput: $("file-input"),
  fileName: $("file-name"),
  clearInput: $("clear-input"),
  customTerms: $("custom-terms"),
  allowlist: $("allowlist"),
  minConfidence: $("min-confidence"),
  minConfidenceOut: $("min-confidence-out"),
  sessionName: $("session-name"),
  passphrase: $("passphrase"),
  analyzeBtn: $("analyze-btn"),
  sanitizeBtn: $("sanitize-btn"),
  suggestBtn: $("suggest-btn"),
  localAiStatus: $("local-ai-status"),
  inputStatus: $("input-status"),
  counts: $("counts"),
  findingsEmpty: $("findings-empty"),
  findingsWrap: $("findings-wrap"),
  findingsBody: $("findings-body"),
  suggestions: $("suggestions"),
  suggestionList: $("suggestion-list"),
  output: $("output-text"),
  sessionInfo: $("session-info"),
  copyBtn: $("copy-btn"),
  downloadBtn: $("download-btn"),
  downloadMappingsBtn: $("download-mappings-btn"),
  mappingsHint: $("mappings-hint"),
  outputStatus: $("output-status"),
  restoreText: $("restore-text"),
  restoreSessionId: $("restore-session-id"),
  restorePassphrase: $("restore-passphrase"),
  mappingsFile: $("mappings-file"),
  mappingsFileName: $("mappings-file-name"),
  restoreBtn: $("restore-btn"),
  useOutputBtn: $("use-output-btn"),
  restored: $("restored-text"),
  copyRestoredBtn: $("copy-restored-btn"),
  restoreStatus: $("restore-status"),
};

const state = {
  csrfToken: null,
  localAiReachable: false,
  lastMappings: null,     // mappings from the most recent sanitize in this tab
  loadedMappings: null,   // mappings loaded from a JSON file
  lastSessionId: null,
};

/* ---------------- Theme ---------------- */

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  const isDark = theme === "dark";
  els.themeLabel.textContent = isDark ? "Light theme" : "Dark theme";
  els.themeToggle.setAttribute("aria-pressed", String(!isDark));
  try { localStorage.setItem("sitr-theme", theme); } catch (e) { /* private mode */ }
}

(function initTheme() {
  let saved = null;
  try { saved = localStorage.getItem("sitr-theme"); } catch (e) { /* ignore */ }
  if (saved === "light" || saved === "dark") {
    applyTheme(saved);
  } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
    applyTheme("light");
  } else {
    applyTheme("dark");
  }
})();

els.themeToggle.addEventListener("click", () => {
  applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
});

/* ---------------- API helpers ---------------- */

async function fetchCsrf() {
  const res = await fetch("/api/session", { credentials: "same-origin" });
  if (!res.ok) throw new Error("Could not start a local session (HTTP " + res.status + ").");
  const data = await res.json();
  state.csrfToken = data.csrf_token || null;
  return state.csrfToken;
}

async function apiPost(path, body) {
  if (!state.csrfToken) await fetchCsrf();
  const send = () => fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      "X-Sitr-CSRF": state.csrfToken || "",
    },
    body: JSON.stringify(body),
  });
  let res = await send();
  if (res.status === 403) {
    // Session may have rotated; refresh the token once and retry.
    await fetchCsrf();
    res = await send();
  }
  let data = null;
  const raw = await res.text();
  if (raw) {
    try { data = JSON.parse(raw); } catch (e) { data = null; }
  }
  if (!res.ok) {
    const message = (data && (data.error || data.detail || data.message)) ||
      ("Request failed (HTTP " + res.status + ").");
    const err = new Error(message);
    err.status = res.status;
    throw err;
  }
  return data || {};
}

function setStatus(el, message, kind) {
  el.textContent = message || "";
  el.classList.toggle("status-error", kind === "error");
  el.classList.toggle("status-ok", kind === "ok");
}

function setBusy(button, busy, busyLabel) {
  if (busy) {
    button.dataset.label = button.textContent;
    if (busyLabel) button.textContent = busyLabel;
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
  } else {
    if (button.dataset.label) button.textContent = button.dataset.label;
    button.disabled = false;
    button.removeAttribute("aria-busy");
  }
}

/* ---------------- Health / local AI status ---------------- */

async function checkHealth() {
  try {
    const res = await fetch("/api/health", { credentials: "same-origin" });
    if (!res.ok) throw new Error("HTTP " + res.status);
    const data = await res.json();
    const version = data.version ? " · v" + data.version : "";
    els.healthDot.className = "dot " + (data.ok ? "dot-ok" : "dot-bad");
    els.healthText.textContent = data.ok
      ? "Local service ready" + version
      : "Local service reported a problem" + version;

    const ai = data.local_ai || {};
    state.localAiReachable = Boolean(ai.reachable);
    els.suggestBtn.disabled = !state.localAiReachable;
    if (ai.reachable) {
      els.localAiStatus.textContent =
        "Local AI: reachable on this device. Suggestions are for your manual review and are never applied automatically.";
    } else if (ai.configured) {
      els.localAiStatus.textContent =
        "Local AI: configured but not reachable right now. Analysis and sanitizing still work without it.";
    } else {
      els.localAiStatus.textContent =
        "Local AI: not configured. Analysis and sanitizing work fully without it.";
    }
  } catch (e) {
    els.healthDot.className = "dot dot-bad";
    els.healthText.textContent = "Local service unreachable — is Sitr running?";
    els.localAiStatus.textContent = "Local AI: unknown while the local service is unreachable.";
    els.suggestBtn.disabled = true;
    state.localAiReachable = false;
  }
}

/* ---------------- Input helpers ---------------- */

function updateCharCount() {
  const n = els.input.value.length;
  els.charCount.textContent = n.toLocaleString() + (n === 1 ? " character" : " characters");
}
els.input.addEventListener("input", updateCharCount);
updateCharCount();

els.clearInput.addEventListener("click", () => {
  els.input.value = "";
  els.fileName.textContent = "";
  els.fileInput.value = "";
  updateCharCount();
  setStatus(els.inputStatus, "");
  els.input.focus();
});

const MAX_FILE_BYTES = 5 * 1024 * 1024;

function readFileAsText(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ""));
    reader.onerror = () => reject(new Error("Could not read that file."));
    reader.readAsText(file);
  });
}

els.fileInput.addEventListener("change", async () => {
  const file = els.fileInput.files && els.fileInput.files[0];
  if (!file) return;
  if (file.size > MAX_FILE_BYTES) {
    setStatus(els.inputStatus, "That file is larger than 5 MB. Paste the relevant part instead.", "error");
    els.fileInput.value = "";
    return;
  }
  try {
    els.input.value = await readFileAsText(file);
    els.fileName.textContent = file.name;
    updateCharCount();
    setStatus(els.inputStatus, "Loaded " + file.name + " locally. Review it, then Analyze or Sanitize.", "ok");
  } catch (e) {
    setStatus(els.inputStatus, e.message, "error");
  }
});

function parseTerms(text) {
  return text.split(/\r?\n/).map((t) => t.trim()).filter(Boolean);
}

function selectedCategories() {
  return Array.from(document.querySelectorAll('input[name="category"]:checked'))
    .map((c) => c.value);
}

function selectedMode() {
  const checked = document.querySelector('input[name="mode"]:checked');
  return checked ? checked.value : "pseudonymize";
}

els.minConfidence.addEventListener("input", () => {
  els.minConfidenceOut.textContent = els.minConfidence.value + "%";
});

function requireText(statusEl) {
  if (!els.input.value.trim()) {
    setStatus(statusEl, "Paste or load some text first.", "error");
    els.input.focus();
    return false;
  }
  return true;
}

/* ---------------- Findings rendering ---------------- */

function normalizeConfidence(value) {
  let n = Number(value);
  if (!Number.isFinite(n)) return null;
  if (n > 1) n = n / 100;
  return Math.max(0, Math.min(1, n));
}

function renderCounts(counts, findings) {
  let parts = [];
  if (counts && typeof counts === "object" && !Array.isArray(counts)) {
    parts = Object.keys(counts)
      .filter((k) => Number(counts[k]) > 0)
      .sort()
      .map((k) => k + ": " + counts[k]);
  }
  const total = Array.isArray(findings) ? findings.length : 0;
  if (!parts.length && total) parts = ["total: " + total];
  els.counts.textContent = parts.length ? parts.join(" · ") : (total === 0 ? "No findings" : "");
}

function renderFindings(findings, counts) {
  const list = Array.isArray(findings) ? findings : [];
  els.findingsBody.replaceChildren();
  renderCounts(counts, list);

  if (!list.length) {
    els.findingsWrap.hidden = true;
    els.findingsEmpty.hidden = false;
    els.findingsEmpty.textContent =
      "No sensitive items detected with the current settings. Detection is not guaranteed complete — still review the text yourself before sharing.";
    return;
  }

  els.findingsEmpty.hidden = true;
  els.findingsWrap.hidden = false;

  for (const finding of list) {
    const row = document.createElement("tr");

    const typeCell = document.createElement("td");
    const pill = document.createElement("span");
    pill.className = "type-pill";
    pill.textContent = finding.type || "unknown";
    typeCell.appendChild(pill);

    const previewCell = document.createElement("td");
    previewCell.className = "preview";
    previewCell.setAttribute("dir", "auto");
    previewCell.textContent = finding.preview != null ? String(finding.preview) : "—";

    const confCell = document.createElement("td");
    const conf = normalizeConfidence(finding.confidence);
    if (conf === null) {
      confCell.textContent = "—";
    } else {
      const wrap = document.createElement("span");
      wrap.className = "conf" + (conf < 0.6 ? " conf-low" : "");
      const bar = document.createElement("span");
      bar.className = "conf-bar";
      bar.setAttribute("aria-hidden", "true");
      const fill = document.createElement("span");
      fill.className = "conf-fill";
      fill.style.width = Math.round(conf * 100) + "%";
      bar.appendChild(fill);
      const label = document.createElement("span");
      label.textContent = Math.round(conf * 100) + "%";
      wrap.append(bar, label);
      confCell.appendChild(wrap);
    }

    const posCell = document.createElement("td");
    posCell.className = "pos";
    posCell.textContent =
      (finding.start != null && finding.end != null)
        ? finding.start + "–" + finding.end
        : "—";

    row.append(typeCell, previewCell, confCell, posCell);
    els.findingsBody.appendChild(row);
  }
}

/* ---------------- Analyze / Sanitize ---------------- */

els.analyzeBtn.addEventListener("click", async () => {
  if (!requireText(els.inputStatus)) return;
  setBusy(els.analyzeBtn, true, "Analyzing…");
  setStatus(els.inputStatus, "");
  try {
    const data = await apiPost("/api/analyze", {
      text: els.input.value,
      custom_terms: parseTerms(els.customTerms.value),
      allowlist: parseTerms(els.allowlist.value),
      min_confidence: Number(els.minConfidence.value) / 100,
    });
    renderFindings(data.findings, data.counts);
    const n = Array.isArray(data.findings) ? data.findings.length : 0;
    setStatus(els.inputStatus,
      n ? "Analysis complete: " + n + " item(s) would be hidden. Nothing was changed yet."
        : "Analysis complete: nothing detected with the current settings.",
      "ok");
  } catch (e) {
    setStatus(els.inputStatus, e.message, "error");
  } finally {
    setBusy(els.analyzeBtn, false);
  }
});

els.sanitizeBtn.addEventListener("click", async () => {
  if (!requireText(els.inputStatus)) return;
  setBusy(els.sanitizeBtn, true, "Sanitizing…");
  setStatus(els.inputStatus, "");
  setStatus(els.outputStatus, "");
  try {
    const data = await apiPost("/api/sanitize", {
      text: els.input.value,
      mode: selectedMode(),
      categories: selectedCategories(),
      custom_terms: parseTerms(els.customTerms.value),
      allowlist: parseTerms(els.allowlist.value),
      passphrase: els.passphrase.value || null,
      session_name: els.sessionName.value.trim() || null,
    });

    els.output.value = data.sanitized != null ? String(data.sanitized) : "";
    renderFindings(data.findings, data.counts);

    state.lastMappings = data.mappings != null ? data.mappings : null;
    state.lastSessionId = data.session_id || null;
    if (state.lastSessionId) els.restoreSessionId.value = state.lastSessionId;

    const mappingsCount = data.mappings_count != null
      ? data.mappings_count
      : (state.lastMappings && typeof state.lastMappings === "object"
          ? Object.keys(state.lastMappings).length : 0);

    const info = [];
    if (mappingsCount) info.push(mappingsCount + " mapping(s)");
    if (state.lastSessionId) info.push("session " + state.lastSessionId);
    els.sessionInfo.textContent = info.join(" · ");

    const hasOutput = els.output.value.length > 0;
    els.copyBtn.disabled = !hasOutput;
    els.downloadBtn.disabled = !hasOutput;
    els.downloadMappingsBtn.disabled = !state.lastMappings;
    els.mappingsHint.hidden = !state.lastMappings;

    setStatus(els.outputStatus,
      "Sanitized locally. Review the output before sharing — detection is not guaranteed complete.",
      "ok");
    els.output.focus();
    els.output.select();
  } catch (e) {
    setStatus(els.inputStatus, e.message, "error");
  } finally {
    setBusy(els.sanitizeBtn, false);
  }
});

/* ---------------- Local AI suggestions (manual review only) ---------------- */

els.suggestBtn.addEventListener("click", async () => {
  if (!requireText(els.inputStatus)) return;
  setBusy(els.suggestBtn, true, "Asking local AI…");
  setStatus(els.inputStatus, "");
  try {
    const data = await apiPost("/api/local-ai/suggest", { text: els.input.value });
    const suggestions = Array.isArray(data.suggestions) ? data.suggestions : [];
    els.suggestionList.replaceChildren();
    els.suggestions.hidden = false;

    if (!suggestions.length) {
      const li = document.createElement("li");
      li.textContent = "The local AI suggested nothing extra. That is not a guarantee the text is clean.";
      els.suggestionList.appendChild(li);
    }

    for (const suggestion of suggestions) {
      const li = document.createElement("li");

      const text = document.createElement("div");
      text.className = "suggestion-text";
      text.setAttribute("dir", "auto");
      text.textContent = suggestion.text != null ? String(suggestion.text) : "";

      const meta = document.createElement("div");
      meta.className = "suggestion-meta";
      const bits = [];
      if (suggestion.type) bits.push(suggestion.type);
      if (suggestion.reason) bits.push(suggestion.reason);
      meta.textContent = bits.join(" — ");

      const addBtn = document.createElement("button");
      addBtn.type = "button";
      addBtn.className = "btn btn-secondary";
      addBtn.textContent = "Add to custom terms";
      addBtn.addEventListener("click", () => {
        const term = String(suggestion.text || "").trim();
        if (!term) return;
        const existing = parseTerms(els.customTerms.value);
        if (!existing.includes(term)) {
          els.customTerms.value = existing.concat(term).join("\n");
        }
        addBtn.disabled = true;
        addBtn.textContent = "Added — sanitize again to apply";
        const customBox = document.querySelector('input[name="category"][value="custom"]');
        if (customBox) customBox.checked = true;
      });

      li.append(text, meta, addBtn);
      els.suggestionList.appendChild(li);
    }
    setStatus(els.inputStatus,
      "Local AI suggestions are shown for your review only. Nothing was applied automatically.", "ok");
  } catch (e) {
    els.suggestions.hidden = true;
    setStatus(els.inputStatus,
      e.status === 503
        ? "Local AI is unavailable right now. " + e.message
        : e.message,
      "error");
    checkHealth();
  } finally {
    setBusy(els.suggestBtn, false);
    els.suggestBtn.disabled = !state.localAiReachable;
  }
});

/* ---------------- Copy / download ---------------- */

async function copyText(textarea, statusEl, okMessage) {
  const text = textarea.value;
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    setStatus(statusEl, okMessage, "ok");
  } catch (e) {
    textarea.focus();
    textarea.select();
    let copied = false;
    try { copied = document.execCommand("copy"); } catch (err) { copied = false; }
    setStatus(statusEl,
      copied ? okMessage : "Copy was blocked by the browser; the text is selected, press Ctrl+C.",
      copied ? "ok" : "error");
  }
}

function download(filename, content, type) {
  const blob = new Blob([content], { type: type || "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

els.copyBtn.addEventListener("click", () =>
  copyText(els.output, els.outputStatus, "Sanitized text copied."));

els.downloadBtn.addEventListener("click", () => {
  if (!els.output.value) return;
  const name = (els.sessionName.value.trim() || "sitr-sanitized").replace(/[^\w\- ]+/g, "").trim() || "sitr-sanitized";
  download(name + ".txt", els.output.value);
  setStatus(els.outputStatus, "Sanitized text downloaded.", "ok");
});

els.downloadMappingsBtn.addEventListener("click", () => {
  if (!state.lastMappings) return;
  download("sitr-mappings.json",
    JSON.stringify({ session_id: state.lastSessionId, mappings: state.lastMappings }, null, 2),
    "application/json;charset=utf-8");
  setStatus(els.outputStatus,
    "Mappings downloaded. Keep this file private and separate from the sanitized text.", "ok");
});

/* ---------------- Restore ---------------- */

els.useOutputBtn.addEventListener("click", () => {
  if (!els.output.value) {
    setStatus(els.restoreStatus, "There is no sanitized output yet.", "error");
    return;
  }
  els.restoreText.value = els.output.value;
  setStatus(els.restoreStatus, "");
  els.restoreText.focus();
});

els.mappingsFile.addEventListener("change", async () => {
  const file = els.mappingsFile.files && els.mappingsFile.files[0];
  if (!file) return;
  try {
    const parsed = JSON.parse(await readFileAsText(file));
    if (parsed && typeof parsed === "object" && "mappings" in parsed) {
      state.loadedMappings = parsed.mappings;
      if (parsed.session_id && !els.restoreSessionId.value) {
        els.restoreSessionId.value = parsed.session_id;
      }
    } else if (parsed && typeof parsed === "object") {
      state.loadedMappings = parsed;
    } else {
      throw new Error("That JSON does not look like Sitr mappings.");
    }
    els.mappingsFileName.textContent = file.name;
    setStatus(els.restoreStatus, "Mappings loaded locally from " + file.name + ".", "ok");
  } catch (e) {
    state.loadedMappings = null;
    els.mappingsFileName.textContent = "";
    setStatus(els.restoreStatus, "Could not load mappings: " + e.message, "error");
  }
});

els.restoreBtn.addEventListener("click", async () => {
  if (!els.restoreText.value.trim()) {
    setStatus(els.restoreStatus, "Paste the text to restore first.", "error");
    els.restoreText.focus();
    return;
  }
  const mappings = state.loadedMappings != null ? state.loadedMappings : state.lastMappings;
  const sessionId = els.restoreSessionId.value.trim() || null;
  if (!mappings && !sessionId) {
    setStatus(els.restoreStatus,
      "Nothing to restore with yet: sanitize something first, load a mappings JSON, or enter a saved session ID.",
      "error");
    return;
  }
  setBusy(els.restoreBtn, true, "Restoring…");
  setStatus(els.restoreStatus, "");
  try {
    const data = await apiPost("/api/restore", {
      text: els.restoreText.value,
      session_id: sessionId,
      passphrase: els.restorePassphrase.value || els.passphrase.value || null,
      mappings: mappings != null ? mappings : null,
    });
    els.restored.value = data.restored != null ? String(data.restored) : "";
    els.copyRestoredBtn.disabled = !els.restored.value;
    setStatus(els.restoreStatus, "Restored locally on this device.", "ok");
  } catch (e) {
    setStatus(els.restoreStatus, e.message, "error");
  } finally {
    setBusy(els.restoreBtn, false);
  }
});

els.copyRestoredBtn.addEventListener("click", () =>
  copyText(els.restored, els.restoreStatus, "Restored text copied."));

/* ---------------- Init ---------------- */

checkHealth();
