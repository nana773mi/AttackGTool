const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8000/api";
const API_ORIGIN = API_BASE.replace(/\/api\/?$/, "");

async function request(path, options = {}) {
  const response = await fetch(`${API_BASE}${path}`, {
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {})
    },
    ...options
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(text || `Request failed: ${response.status}`);
  }
  return response.json();
}

export function fetchTemplates() {
  return request("/templates", { method: "GET" });
}

export function modifyTopology(payload) {
  return request("/modify", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function saveTopology(payload) {
  return request("/save", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function fetchPrologCandidates(payload) {
  return request("/prolog/candidates", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function generatePrologDraft(payload) {
  return request("/prolog/draft", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function validatePrologFacts(payload) {
  return request("/prolog/validate", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function savePrologFacts(payload) {
  return request("/prolog/save", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function fetchVulnerabilityContext(payload) {
  return request("/vulnerabilities/context", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function recommendVulnerabilities(payload) {
  return request("/vulnerabilities/recommend", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function generateAttackGraph(payload) {
  return request("/attackgraph/generate", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function generateAttackGraphReport(payload) {
  return request("/attackgraph/report", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function fetchHistory() {
  return request("/history", { method: "GET" });
}

export function resolveApiFileUrl(path) {
  if (!path) return "";
  if (/^https?:\/\//i.test(path)) return path;
  return `${API_ORIGIN}${path.startsWith("/") ? path : `/${path}`}`;
}
