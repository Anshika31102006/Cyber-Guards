/************************************************************************
 * CyberGuardians — Refactored, Modernized Frontend Engine
 * - Dynamic, secure masking of local storage check history.
 * - Structured event binding (No inline HTML handlers).
 * - Animated Circular score gauges.
 * - Secure HTML injections protecting against XSS injections.
 * - Custom Toast notifications replacing browser alert windows.
 ************************************************************************/

// ---------- CONFIG & DATA ----------
const STORAGE_KEY = "cg_data_v1";
const defaultState = {
  checks: [],
  alerts: [],
  stats: { total: 0, low: 0, medium: 0, high: 0 },
  last: null
};

// Curated Educational News
const NEWS = [
  {
    title: "Massive SMS Phishing Campaign Targets Banking Credentials",
    date: "2026-06-15",
    summary: "Attackers are dispatching high-priority transaction reports with embedded spoofed domains. Never supply OTP numbers or login credentials to unauthorized messaging pages."
  },
  {
    title: "Credential Stuffing Breaches Spread via Consolidated Lists",
    date: "2026-06-08",
    summary: "Leaked database credential listings are targeted by bot attacks to access auxiliary service panels. Multi-Factor Authentication (MFA) protects account entry even when key passwords leak."
  },
  {
    title: "Phishing Attackers Impersonate Refund & Utility Portals",
    date: "2026-06-02",
    summary: "Fraudulent refund campaigns are posing as energy providers or tax rebates to extract personal bank info. Authenticate link details directly through service providers."
  },
  {
    title: "SIM Swap Scams Exploit Public Identity Indicators",
    date: "2026-05-28",
    summary: "Identity brokers scrape phone registries to execute carrier transfers, capturing SMS validation codes. Set up accounts with carrier lock codes and authenticators."
  }
];

let state = loadState();

// ---------- UTILITIES: SENSITIVE DATA MASKING ----------
function maskSensitiveData(text, type) {
  if (!text) return "";

  // 1. Mask credit cards
  const ccRegex = /\b(?:\d[ -]*?){13,19}\b/g;
  text = text.replace(ccRegex, (ccVal) => {
    let clean = ccVal.replace(/\D/g, "");
    if (clean.length >= 13 && clean.length <= 19) {
      return "•••• •••• •••• " + clean.slice(-4);
    }
    return ccVal;
  });

  // 2. Mask password lines (e.g., "password: Secret123" -> "password: •••••••••")
  const passKeywords = /(pass|password|pwd|secret|pin|cvv|otp|one-time)\s*[:=]\s*([^\s\n]+)/gi;
  text = text.replace(passKeywords, (match, key, val) => {
    return key + ": " + "•".repeat(Math.max(4, val.length));
  });

  // 3. Mask emails (e.g., "john.doe@example.com" -> "j***e@example.com")
  const emailRegex = /([a-zA-Z0-9._%+-]+)@([a-z0-9.-]+\.[a-z]{2,})/gi;
  text = text.replace(emailRegex, (match, user, domain) => {
    if (user.length <= 2) {
      return user[0] + "***@" + domain;
    }
    return user[0] + "***" + user[user.length - 1] + "@" + domain;
  });

  // 4. Mask phone numbers
  const phoneRegex = /(\+?\d{1,3})?[\s-]?\(?(\d{2,4})\)?[\s-]?(\d{3,4})[\s-]?(\d{3,4})/g;
  text = text.replace(phoneRegex, (match, country, area, mid, last) => {
    let countryStr = country ? country + " " : "";
    let areaStr = area ? "(" + area + ") " : "";
    return countryStr + areaStr + "•••-••••";
  });

  // 5. Mask URL parameters
  const urlRegex = /(https?:\/\/[^\s\n]+)/gi;
  text = text.replace(urlRegex, (match) => {
    try {
      let urlObj = new URL(match);
      if (urlObj.search) {
        let params = new URLSearchParams(urlObj.search);
        for (let key of params.keys()) {
          params.set(key, "••••");
        }
        urlObj.search = params.toString();
      }
      return urlObj.toString();
    } catch (e) {
      return match;
    }
  });

  return text;
}

// ---------- STATE MANAGEMENT ----------
function loadState() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    const parsed = raw ? JSON.parse(raw) : JSON.parse(JSON.stringify(defaultState));
    
    // Mask existing raw records if plain text existed in browser
    if (parsed.checks && parsed.checks.length > 0) {
      parsed.checks = parsed.checks.map(c => {
        c.raw = maskSensitiveData(c.raw, c.detectedType);
        return c;
      });
    }
    if (parsed.alerts && parsed.alerts.length > 0) {
      parsed.alerts = parsed.alerts.map(a => {
        a.raw = maskSensitiveData(a.raw, a.detectedType);
        return a;
      });
    }
    if (parsed.last) {
      parsed.last.raw = maskSensitiveData(parsed.last.raw, parsed.last.detectedType);
    }
    return parsed;
  } catch (e) {
    console.warn("Storage load error", e);
    return JSON.parse(JSON.stringify(defaultState));
  }
}

function saveState(s) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(s));
  } catch (e) {
    console.warn("Storage save error", e);
  }
}

// ---------- CUSTOM TOAST NOTIFICATION ----------
function showToast(message, type = "info") {
  const container = document.getElementById("toast-container");
  if (!container) return;

  const toast = document.createElement("div");
  toast.className = `toast ${type}`;

  const icon = document.createElement("span");
  icon.style.display = "inline-flex";
  if (type === "success") {
    icon.innerHTML = `<svg width="18" height="18" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"/></svg>`;
    icon.style.color = "var(--success)";
  } else if (type === "error") {
    icon.innerHTML = `<svg width="18" height="18" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"/></svg>`;
    icon.style.color = "var(--danger)";
  } else {
    icon.innerHTML = `<svg width="18" height="18" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>`;
    icon.style.color = "var(--accent-1)";
  }
  toast.appendChild(icon);

  const textSpan = document.createElement("span");
  textSpan.textContent = message;
  toast.appendChild(textSpan);

  const closeBtn = document.createElement("button");
  closeBtn.className = "toast-close";
  closeBtn.innerHTML = "&times;";
  closeBtn.addEventListener("click", () => {
    toast.style.animation = "toastOut 0.3s cubic-bezier(0.16, 1, 0.3, 1) forwards";
    setTimeout(() => { toast.remove(); }, 300);
  });
  toast.appendChild(closeBtn);

  container.appendChild(toast);

  // Auto-remove
  setTimeout(() => {
    if (toast.parentNode) {
      toast.style.animation = "toastOut 0.3s cubic-bezier(0.16, 1, 0.3, 1) forwards";
      setTimeout(() => { toast.remove(); }, 300);
    }
  }, 4000);
}

// ---------- UI NAVIGATION ----------
function navTo(e) {
  let target;
  if (e && e.currentTarget) {
    target = e.currentTarget.dataset.target;
  } else if (typeof e === "string") {
    target = e;
  } else {
    target = "dashboard";
  }

  document.querySelectorAll(".nav-item").forEach(n => {
    n.classList.toggle("active", n.dataset.target === target);
  });
  document.querySelectorAll(".view").forEach(v => {
    v.style.display = "none";
  });

  const el = document.getElementById("view-" + target);
  if (el) {
    el.style.display = "block";
    el.style.animation = "fadeIn 0.4s cubic-bezier(0.4, 0, 0.2, 1) forwards";
  }

  // Handle Hash Location
  history.replaceState(null, '', '#' + target);
  renderAll();
}

function enterDashboard() {
  document.getElementById("homepage").style.display = "none";
  document.getElementById("dashboard-section").style.display = "grid";
  navTo("dashboard");
}

// ---------- LOGO LOADER ----------
function initLogo() {
  const img = document.getElementById("brandLogo");
  const fallback = document.getElementById("logoFallback");

  if (!img || !fallback) return;

  img.addEventListener("load", () => {
    img.style.display = "block";
    fallback.style.display = "none";
  });

  img.addEventListener("error", () => {
    img.style.display = "none";
    fallback.style.display = "block";
  });

  if (img.complete) {
    if (img.naturalWidth > 0) {
      img.style.display = "block";
      fallback.style.display = "none";
    } else {
      img.style.display = "none";
      fallback.style.display = "block";
    }
  }
}

// ---------- THREAT HEURISTICS SCAN ENGINE ----------
function scoreText(text, forcedType = "auto") {
  const lowered = text.toLowerCase();
  const tokens = text.split(/\s+/).filter(Boolean);
  let score = 8; // base risk score
  let reasons = [];

  // Detect core categories
  const emailRegex = /[a-zA-Z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i;
  const email = text.match(emailRegex);

  const phoneRegex = /(\+?\d{1,3})?[\s-]?\(?\d{2,4}\)?[\s-]?\d{3,4}[\s-]?\d{3,4}/;
  const phone = text.match(phoneRegex);

  const urlRegex = /(https?:\/\/)?(www\.)?[a-z0-9\-]+\.[a-z]{2,}(\/\S*)?/i;
  const url = text.match(urlRegex);

  const ccRegex = /(?:\d[ -]*?){13,19}/;
  const cc = text.match(ccRegex);

  // Check keywords
  const sensitiveKeywords = [
    "password", "pass", "pwd", "ssn", "social security", "cvv", "credit card", 
    "card number", "pin", "otp", "one-time", "bank account", "account number", "routing"
  ];
  const foundKeywords = sensitiveKeywords.filter(k => lowered.includes(k));

  const capitalized = tokens.filter(t => /^[A-Z][a-z]{1,}/.test(t));

  // Risk weighting logic
  if (email) { score += 28; reasons.push("Email address matched"); }
  if (phone && phone[0].replace(/\D/g, "").length >= 7) { score += 20; reasons.push("Phone details matching"); }
  if (url) { score += 22; reasons.push("Link address pattern"); }
  if (cc) { score += 30; reasons.push("Possible credit card credentials"); }

  if (foundKeywords.length) {
    score += Math.min(40, foundKeywords.length * 18);
    reasons.push("Critical labels: " + foundKeywords.join(", "));
  }

  if (capitalized.length >= 2 && text.length < 80) {
    score += 8; reasons.push("Capitalized identity indicators");
  }

  if (text.length > 120) {
    score += 10; reasons.push("Voluminous string values");
  }

  // Penalize clean entries
  if (!email && !phone && !url && foundKeywords.length === 0 && !cc) {
    score = Math.max(3, score - 5);
    reasons.push("No explicit identifiers verified");
  }

  score = Math.max(0, Math.min(100, Math.round(score)));
  let detectedType = forcedType === "auto" ? detectType(text) : forcedType;

  // Compile warning labels & suggestions
  let label = "Low", color = "var(--success)";
  if (score > 60) {
    label = "High";
    color = "var(--danger)";
  } else if (score > 30) {
    label = "Medium";
    color = "var(--warn)";
  }

  const suggestions = generateSuggestions({ score, label, email, phone, url, cc, foundKeywords });
  const now = new Date().toISOString();

  // Mask user inputs before saving
  const maskedText = maskSensitiveData(text, detectedType);

  return {
    timestamp: now,
    raw: maskedText,
    score,
    label,
    color,
    reasons,
    suggestions,
    detectedType
  };
}

function detectType(text) {
  if (/[a-zA-Z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i.test(text)) return "email";
  if (/https?:\/\/|www\./i.test(text)) return "link";
  if (/(?:\+?\d{1,3})?[\s-]?\(?\d{2,4}\)?[\s-]?\d{3,4}[\s-]?\d{3,4}/.test(text)) return "phone";
  if (text.length < 200) return "sms";
  return "other";
}

function generateSuggestions({ score, label, email, phone, url, cc, foundKeywords }) {
  const suggestions = [];

  if (label === "High") {
    suggestions.push("Highly sensitive values detected. Avoid distributing this data.");
    suggestions.push("Rotate exposed passwords and enable active Authenticator/MFA protocols.");
    suggestions.push("Lodge support tickets if card data or SSNs are suspected of leakage.");
  } else if (label === "Medium") {
    suggestions.push("Exercise sharing caution; restrict exposure limits to trusted hosts.");
    suggestions.push("Consider masking or redacting sensitive portions before sharing.");
  } else {
    suggestions.push("No critical exposures identified, but check source authenticity before copying.");
  }

  if (email) suggestions.push("Substitute personal emails with aliases on public systems.");
  if (phone) suggestions.push("Configure carrier lock codes to suppress SIM swap takeovers.");
  if (url) suggestions.push("Avoid shortened links and verify domain registers before logging in.");
  if (cc) suggestions.push("Card pattern detected: block cards if this occurred on external sites.");
  if (foundKeywords.length) suggestions.push("Contains sensitive identifiers: scrub values clean before transfer.");

  return Array.from(new Set(suggestions));
}

// ---------- UI CONTROLLER & RENDERING ----------
function analyzeInput() {
  const raw = document.getElementById("inputText").value.trim();
  if (!raw) {
    showToast("Please enter an email, link, message, or card details to inspect.", "error");
    return;
  }
  const selectedType = document.getElementById("inputType").value;
  const processing = document.getElementById("processing");
  processing.textContent = "Assessing Risk...";

  setTimeout(() => {
    const result = scoreText(raw, selectedType);
    showResult(result);
    saveCheck(result);
    processing.textContent = "";
    showToast("Assessment score generated successfully.", "success");
  }, 250);
}

function runQuickCheck() {
  const val = document.getElementById("quickInput").value.trim();
  if (!val) {
    showToast("Enter a query value in the input field.", "error");
    return;
  }
  document.getElementById("inputText").value = val;
  document.getElementById("inputType").value = "auto";
  
  navTo("check");
  analyzeInput();
}

function showResult(result) {
  document.getElementById("resultBox").style.display = "block";
  document.getElementById("scoreValue").textContent = result.score;
  
  // Cleanly display metadata without XSS vulnerability
  const metaWrap = document.getElementById("scoreMeta");
  metaWrap.textContent = "";
  
  const boldType = document.createElement("strong");
  boldType.textContent = result.detectedType.toUpperCase();
  metaWrap.appendChild(boldType);
  
  const spanDetails = document.createElement("span");
  spanDetails.textContent = ` • Exposure Indicators: ${result.reasons.join("; ") || "None found"}`;
  metaWrap.appendChild(spanDetails);

  // Update Circular Gauge & Falls Back Linear Bar
  const pill = document.getElementById("riskPill");
  pill.textContent = result.label;
  pill.style.color = result.color;

  const bar = document.getElementById("riskBar");
  if (bar) {
    bar.style.width = result.score + "%";
    bar.style.background = result.color;
  }

  const gaugeFill = document.getElementById("gaugeFill");
  if (gaugeFill) {
    const circumference = 2 * Math.PI * 40; // 251.2
    const offset = circumference - (result.score / 100) * circumference;
    gaugeFill.style.strokeDashoffset = offset;
    gaugeFill.style.stroke = result.color;
  }

  // Suggestions List Rendering (TextContent protected)
  const sugList = document.getElementById("suggestions");
  sugList.innerHTML = "";
  result.suggestions.forEach(s => {
    const chip = document.createElement("div");
    chip.className = "suggestion-chip";
    chip.textContent = s;
    sugList.appendChild(chip);
  });

  window._lastResult = result;
  state.last = result;
  renderAll();
}

function saveCheck(result) {
  state.checks.unshift(result);
  state.stats.total = state.checks.length;
  
  const lowCount = state.checks.filter(c => c.label === "Low").length;
  const medCount = state.checks.filter(c => c.label === "Medium").length;
  const highCount = state.checks.filter(c => c.label === "High").length;
  
  state.stats.low = lowCount;
  state.stats.medium = medCount;
  state.stats.high = highCount;
  state.last = result;
  saveState(state);
}

function addToAlerts() {
  const result = window._lastResult;
  if (!result) {
    showToast("Evaluate an entry first before saving.", "error");
    return;
  }
  
  // Prevent duplicate alert stamps
  const exists = state.alerts.some(a => a.raw === result.raw && a.score === result.score);
  if (exists) {
    showToast("This vulnerability is already logged.", "info");
    return;
  }

  state.alerts.unshift(Object.assign({ id: Date.now() }, result));
  saveState(state);
  renderAll();
  showToast("Vulnerability logged in Saved Alerts.", "success");
}

function removeAlert(id) {
  state.alerts = state.alerts.filter(a => a.id !== id);
  saveState(state);
  renderAll();
  showToast("Alert entry removed.", "info");
}

function clearAlerts() {
  if (state.alerts.length === 0) {
    showToast("No active alerts to wipe.", "info");
    return;
  }
  if (!confirm("Wipe all locally saved alerts?")) return;
  state.alerts = [];
  saveState(state);
  renderAll();
  showToast("Alert records cleared.", "success");
}

function clearHistory() {
  if (state.checks.length === 0 && !state.last) {
    showToast("History is already empty.", "info");
    return;
  }
  if (!confirm("Wipe local check history and counter statistics?")) return;
  state = JSON.parse(JSON.stringify(defaultState));
  saveState(state);
  renderAll();
  showToast("Historical data cleared.", "success");
}

function exportAlerts() {
  if (state.alerts.length === 0) {
    showToast("No alert entries found to export.", "error");
    return;
  }
  try {
    const dataStr = JSON.stringify(state.alerts, null, 2);
    const blob = new Blob([dataStr], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cyberguardians_exposure_alerts_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast("Vulnerability log exported successfully.", "success");
  } catch (e) {
    showToast("Failed to compile export document.", "error");
  }
}

// ---------- STATIC NEWS & SIDEBAR RENDERS ----------
function renderNews() {
  const newsList = document.getElementById("newsList");
  const sidebarNews = document.getElementById("sidebarNews");
  
  if (!newsList || !sidebarNews) return;

  newsList.innerHTML = "";
  sidebarNews.innerHTML = "";

  NEWS.forEach(n => {
    // News Card inside core view
    const item = document.createElement("div");
    item.className = "news-item";

    const h4 = document.createElement("h4");
    h4.textContent = n.title;
    item.appendChild(h4);

    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = `${n.date} • ${n.summary}`;
    item.appendChild(p);

    newsList.appendChild(item);

    // News entry inside sidebar stack
    const sItem = document.createElement("div");
    sItem.className = "news-item";
    sItem.style.padding = "10px";
    sItem.style.border = "none";
    sItem.style.background = "rgba(255,255,255,0.01)";

    const sTitle = document.createElement("div");
    sTitle.style.fontWeight = "700";
    sTitle.style.fontSize = "12px";
    sTitle.style.color = "#fff";
    sTitle.style.marginBottom = "4px";
    sTitle.textContent = n.title;
    sItem.appendChild(sTitle);

    const sDate = document.createElement("div");
    sDate.className = "muted";
    sDate.style.fontSize = "11px";
    sDate.textContent = n.date;
    sItem.appendChild(sDate);

    sidebarNews.appendChild(sItem);
  });
}

function refreshNews() {
  renderNews();
  showToast("Threat advisory feeds updated.", "success");
}

function markAllRead() {
  showToast("Marked all threat feeds as read.", "success");
}

function saveSample() {
  const sampleText = "user.identity@domain.com\npassword: CredentialSecret123\nhttps://portal-authenticator.secure/check?auth=8847ff1a\nCard: 4111-2222-3333-4444";
  document.getElementById("inputText").value = sampleText;
  document.getElementById("inputType").value = "auto";
  showToast("Sample threat template imported.", "info");
}

function copyReport() {
  const r = window._lastResult;
  if (!r) {
    showToast("No active assessment to copy.", "error");
    return;
  }
  const reportString = `[CyberGuardians Risk Assessment]
Exposure Rating: ${r.score}/100 [${r.label}]
Target Category: ${r.detectedType.toUpperCase()}
Exposure Reasons: ${r.reasons.join(", ") || "No credentials matches"}
Remediation suggestions:
${r.suggestions.map(s => `- ${s}`).join("\n")}

Masked Content: ${r.raw}`;

  navigator.clipboard?.writeText(reportString).then(
    () => showToast("Risk assessment copied to clipboard.", "success"),
    () => showToast("Clipboard access rejected.", "error")
  );
}

// ---------- RENDER REFRESH MASTER ----------
function renderAll() {
  // Counters
  document.getElementById("stat-total").textContent = state.stats.total || 0;
  document.getElementById("stat-high").textContent = state.stats.high || 0;
  document.getElementById("stat-medium").textContent = state.stats.medium || 0;
  document.getElementById("stat-low").textContent = state.stats.low || 0;

  // Last check indicators
  const lastCheckText = document.getElementById("lastCheck");
  if (state.last) {
    lastCheckText.textContent = `${state.last.score}/100 — ${state.last.label} • ${new Date(state.last.timestamp).toLocaleString()}`;
    document.getElementById("sidebar-last").textContent = new Date(state.last.timestamp).toLocaleTimeString();
  } else {
    lastCheckText.textContent = "No checks run yet.";
    document.getElementById("sidebar-last").textContent = "—";
  }

  // Top Risk Level Text
  document.getElementById("sidebar-top").textContent = (() => {
    if (state.alerts.length) return `${state.alerts[0].label} (${state.alerts[0].score})`;
    if (state.last) return `${state.last.label} (${state.last.score})`;
    return "—";
  })();

  // 1. Alerts Peek Render (XSS Clean)
  const peek = document.getElementById("alertPeek");
  peek.innerHTML = "";
  if (state.alerts.length === 0) {
    peek.textContent = "No current warnings flagged.";
  } else {
    state.alerts.slice(0, 3).forEach(a => {
      const item = document.createElement("div");
      item.className = "alert-item";
      
      const details = document.createElement("div");
      
      const labelBadge = document.createElement("div");
      labelBadge.className = `alert-badge ${a.label.toLowerCase()}`;
      labelBadge.textContent = `${a.label} • ${a.score}`;
      details.appendChild(labelBadge);
      
      const snippet = document.createElement("div");
      snippet.className = "meta";
      snippet.style.marginTop = "4px";
      snippet.textContent = truncate(a.raw, 45);
      details.appendChild(snippet);
      
      item.appendChild(details);
      
      const timeStr = document.createElement("div");
      timeStr.className = "meta";
      timeStr.style.fontSize = "10px";
      timeStr.textContent = new Date(a.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      item.appendChild(timeStr);

      peek.appendChild(item);
    });
  }

  // 2. Full Alerts View Render (XSS Clean)
  const alertsFull = document.getElementById("alertsFull");
  alertsFull.innerHTML = "";
  if (state.alerts.length === 0) {
    const emptyMsg = document.createElement("div");
    emptyMsg.className = "muted";
    emptyMsg.textContent = "No saved exposures in current index.";
    alertsFull.appendChild(emptyMsg);
  } else {
    state.alerts.forEach(a => {
      const el = document.createElement("div");
      el.className = "alert-item";
      
      const details = document.createElement("div");
      details.className = "alert-item-content";
      
      const badge = document.createElement("span");
      badge.className = `alert-badge ${a.label.toLowerCase()}`;
      badge.textContent = `${a.label} • ${a.score}`;
      details.appendChild(badge);
      
      const textVal = document.createElement("div");
      textVal.className = "title";
      textVal.textContent = truncate(a.raw, 120);
      details.appendChild(textVal);
      
      const meta = document.createElement("div");
      meta.className = "meta";
      meta.textContent = new Date(a.timestamp).toLocaleString();
      details.appendChild(meta);
      
      const actions = document.createElement("div");
      actions.className = "alert-item-right";
      
      const removeBtn = document.createElement("button");
      removeBtn.className = "btn ghost";
      removeBtn.style.padding = "6px 12px";
      removeBtn.style.fontSize = "12px";
      removeBtn.textContent = "Remove";
      removeBtn.addEventListener("click", () => removeAlert(a.id));
      actions.appendChild(removeBtn);
      
      el.appendChild(details);
      el.appendChild(actions);
      alertsFull.appendChild(el);
    });
  }

  // 3. Sidebar mini alert panel (XSS Clean)
  const sidebarAlerts = document.getElementById("sidebarAlerts");
  sidebarAlerts.innerHTML = "";
  if (state.alerts.length === 0) {
    sidebarAlerts.textContent = "No log alerts.";
  } else {
    state.alerts.slice(0, 4).forEach(a => {
      const el = document.createElement("div");
      el.className = "alert-item";
      el.style.padding = "8px";
      el.style.fontSize = "12px";
      
      const info = document.createElement("div");
      info.style.fontWeight = "700";
      info.textContent = `${a.label} • ${a.score}`;
      el.appendChild(info);
      
      const timeStr = document.createElement("div");
      timeStr.className = "meta";
      timeStr.style.fontSize = "10px";
      timeStr.textContent = new Date(a.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      el.appendChild(timeStr);
      
      sidebarAlerts.appendChild(el);
    });
  }

  renderNews();
}

function truncate(s, n = 60) {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

// ---------- SECURE EVENT INITIALIZATION (No Inline HTML) ----------
document.addEventListener("DOMContentLoaded", () => {
  // Bind Nav Items
  document.querySelectorAll(".nav-item").forEach(item => {
    item.addEventListener("click", navTo);
  });

  // Home Page Entering
  const enterBtn = document.getElementById("enterDashboardBtn");
  if (enterBtn) enterBtn.addEventListener("click", enterDashboard);

  // Quick scan panel
  const quickBtn = document.getElementById("quickCheckBtn");
  if (quickBtn) quickBtn.addEventListener("click", runQuickCheck);

  const clearHistoryBtn = document.getElementById("clearHistoryBtn");
  if (clearHistoryBtn) clearHistoryBtn.addEventListener("click", clearHistory);

  // Main scan panel
  const analyzeBtn = document.getElementById("analyzeBtn");
  if (analyzeBtn) analyzeBtn.addEventListener("click", analyzeInput);

  const sampleBtn = document.getElementById("insertSampleBtn");
  if (sampleBtn) sampleBtn.addEventListener("click", saveSample);

  const copyReportBtn = document.getElementById("copyReportBtn");
  if (copyReportBtn) copyReportBtn.addEventListener("click", copyReport);

  const saveAlertBtn = document.getElementById("saveAlertBtn");
  if (saveAlertBtn) saveAlertBtn.addEventListener("click", addToAlerts);

  // Alerts configuration
  const clearAlertsBtn = document.getElementById("clearAlertsBtn");
  if (clearAlertsBtn) clearAlertsBtn.addEventListener("click", clearAlerts);

  const exportAlertsBtn = document.getElementById("exportAlertsBtn");
  if (exportAlertsBtn) exportAlertsBtn.addEventListener("click", exportAlerts);

  // Sidebar controls
  const markReadBtn = document.getElementById("sidebarMarkReadBtn");
  if (markReadBtn) markReadBtn.addEventListener("click", markAllRead);

  const refreshBtn = document.getElementById("sidebarRefreshBtn");
  if (refreshBtn) refreshBtn.addEventListener("click", refreshNews);

  // Accessibility: Enter Key on Quick Input
  const quickInput = document.getElementById("quickInput");
  if (quickInput) {
    quickInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        runQuickCheck();
      }
    });
  }

  // Load state and startup views based on URL hash
  initLogo();
  renderAll();

  const hash = location.hash.replace('#', '') || 'dashboard';
  const matchingNav = document.querySelector(`.nav-item[data-target="${hash}"]`);
  if (matchingNav && hash !== "dashboard") {
    // If URL hash was direct view link, enter app view
    document.getElementById("homepage").style.display = "none";
    document.getElementById("dashboard-section").style.display = "grid";
    matchingNav.click();
  }
});

// Dev exposure
window.CG = {
  state, scoreText, showToast, navTo, addToAlerts, exportAlerts
};