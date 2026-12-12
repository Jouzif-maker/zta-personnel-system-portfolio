// UI layer: talks to the FastAPI backend with fetch() and a bearer token.
let token = null;
const $ = (id) => document.getElementById(id);
// D4: every value that came from the server is escaped before it touches innerHTML
const esc = (v) => String(v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const show = (el, cls, html) => { el.className = "msg " + cls; el.innerHTML = html; };

for (const [slider, out] of [["device_health", "dh-out"], ["location_risk", "lr-out"]]) {
  $(slider).addEventListener("input", () => { $(out).textContent = Number($(slider).value).toFixed(2); });
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers["Authorization"] = "Bearer " + token;
  const res = await fetch(path, { ...options, headers });
  const body = await res.json();
  return { ok: res.ok, status: res.status, body };
}

$("login-btn").onclick = async () => {
  const { ok, body } = await api("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({
      username: $("username").value, password: $("password").value,
      device_health: Number($("device_health").value), location_risk: Number($("location_risk").value),
    }),
  });
  if (ok) {
    token = body.access_token;
    show($("login-result"), "ok", `<b>Access granted.</b> Risk score ${body.risk_score.toFixed(4)} is below the ${body.threshold} threshold. Session lasts ${body.expires_in / 60} minutes.`);
    $("who").textContent = `${$("username").value} (${body.role})`;
    $("app").classList.remove("hidden");
    loadRecords();
  } else {
    const d = body.detail;
    const text = typeof d === "object" && d.risk_score !== undefined
      ? `<b>Access denied.</b> Risk score ${d.risk_score.toFixed(4)} is at or above the ${d.threshold} threshold. Check your password, or connect from a healthy, known device.`
      : `<b>Request rejected.</b> ${esc(Array.isArray(d) ? d.map((e) => e.msg).join("; ") : (d && d.reason) || d)}`;
    show($("login-result"), "bad", text);
  }
};

async function loadRecords() {
  const { body } = await api("/api/personnel");
  $("count").textContent = `(${body.length})`;
  $("rows").innerHTML = body.map((r) => `<tr data-id="${esc(r.employee_id)}"><td>${esc(r.employee_id)}</td><td>${esc(r.full_name)}</td>
    <td>${esc(r.department)}</td><td>${esc(r.role)}</td><td>${esc(r.contract_type)}</td>
    <td class="num">${esc(Number(r.salary).toLocaleString("en-US"))}</td><td><code>${esc(String(r.record_hash).slice(0, 12))}</code></td></tr>`).join("");
}

$("save-btn").onclick = async () => {
  const rec = {};
  for (const f of ["employee_id", "full_name", "department", "role", "contract_type", "salary"]) rec[f] = $("f-" + f).value;
  rec.salary = Number(rec.salary);
  const { ok, status, body } = await api("/api/personnel", { method: "POST", body: JSON.stringify(rec) });
  if (ok) {
    const z = body.salary_zscore === null ? "n/a" : body.salary_zscore;
    show($("save-result"), body.anomaly_flag ? "warn" : "ok",
      `<b>Saved ${esc(body.employee_id)}</b> as audit entry #${esc(body.audit_seq)}. Salary z-score in ${esc(body.department)}: ${esc(z)}.` +
      (body.anomaly_flag ? " <b>Flagged for review:</b> salary is unusual for this department." : ""));
    loadRecords();
  } else if (status === 400) {
    show($("save-result"), "bad", "<b>Not saved.</b> Please fix:<ul>" + body.detail.validation_errors.map((e) => `<li>${esc(e)}</li>`).join("") + "</ul>");
  } else {
    show($("save-result"), "bad", `<b>Not saved (${status}).</b> ${typeof body.detail === "string" ? esc(body.detail) : "Check the form fields."}`);
  }
};

$("verify-btn").onclick = async () => {
  const { body } = await api("/api/audit/verify");
  document.querySelectorAll("tr.flag").forEach((r) => r.classList.remove("flag"));
  if (body.status === "PASS") {
    show($("verify-result"), "ok", `<b>Integrity check passed.</b> ${body.records_checked} records and ${body.audit_entries_checked} audit entries match their SHA-256 hashes.`);
  } else {
    body.tampered_records.forEach((id) => document.querySelector(`tr[data-id="${CSS.escape(id)}"]`)?.classList.add("flag"));
    const missing = body.missing_records || [];
    show($("verify-result"), "bad", `<b>Integrity check failed.</b> Tampered records: ${esc(body.tampered_records.join(", ") || "none")}. ` +
      `Deleted records: ${esc(missing.join(", ") || "none")}. Broken audit-chain links: ${esc(body.broken_chain_links.join(", ") || "none")}.`);
  }
};
