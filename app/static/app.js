"use strict";
const $ = (id) => document.getElementById(id);
let currentId = null;
let ttlTimer = null;

function tokenHeaders() {
  const h = { "Content-Type": "application/json" };
  const t = $("token").value;
  if (t) h["X-Access-Token"] = t;
  return h;
}

function show(el, yes) { el.hidden = !yes; }

function errorText(data) {
  if (Array.isArray(data.detail)) {            // FastAPI validation errors (422)
    return data.detail.map(d => {
      const field = (d.loc || []).slice(1).join(".");
      return (field ? field + ": " : "") + String(d.msg).replace(/^Value error, /, "");
    }).join("\n");
  }
  return data.detail || "Request failed";
}

function renderSteps(steps) {
  const ol = $("steps");
  ol.replaceChildren();
  const icon = { ok: "✔", warn: "⚠", fail: "✘" };
  for (const s of steps) {
    const li = document.createElement("li");
    li.className = s.status;
    const b = document.createElement("strong");
    b.textContent = `${icon[s.status]} ${s.name}`;
    li.append(b, " — ", s.detail || "");
    if (s.ms != null) {
      const ms = document.createElement("span");
      ms.className = "ms";
      ms.textContent = `  (${s.ms} ms)`;
      li.append(ms);
    }
    ol.append(li);
  }
}

function renderSuccess(d) {
  currentId = d.session_id;
  const ul = $("links");
  ul.replaceChildren();
  for (const l of d.links) {
    const li = document.createElement("li");
    const a = document.createElement("a");
    a.href = l.url;
    a.target = "_blank";
    a.rel = "noopener";
    a.textContent = l.url;
    li.append(a, ` → ${l.host}`);
    ul.append(li);
  }
  $("hosts").textContent = d.hosts_file_equivalent;
  $("curl").textContent = d.curl_equivalent;
  let left = d.expires_in;
  clearInterval(ttlTimer);
  const tick = () => {
    $("ttl").textContent = `  Idle timeout: ${Math.ceil(left / 60)} min (resets on every request)`;
  };
  tick();
  show($("success"), true);
}

$("form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const btn = $("go");
  btn.disabled = true;
  btn.textContent = "Checking…";
  show($("result"), true);
  show($("success"), false);
  $("steps").replaceChildren();
  const body = {
    domain: $("domain").value,
    ip: $("ip").value,
    extra_hosts: $("extra").value.split(",").map(s => s.trim()).filter(Boolean),
    scheme: $("scheme").value,
    port: $("port").value ? Number($("port").value) : null,
    verify_tls: $("verify").checked,
  };
  try {
    const r = await fetch("/api/previews", {
      method: "POST", headers: tokenHeaders(), body: JSON.stringify(body),
    });
    const data = await r.json();
    if (!r.ok) {
      const li = document.createElement("li");
      li.className = "err";
      li.textContent = errorText(data);
      $("steps").append(li);
    } else {
      renderSteps(data.steps);
      if (data.ok) renderSuccess(data);
    }
  } catch (e) {
    const li = document.createElement("li");
    li.className = "err";
    li.textContent = "Network error: " + e.message;
    $("steps").append(li);
  } finally {
    btn.disabled = false;
    btn.textContent = "Start preview";
  }
});

$("stop").addEventListener("click", async () => {
  if (!currentId) return;
  await fetch(`/api/previews/${currentId}`, { method: "DELETE", headers: tokenHeaders() });
  currentId = null;
  show($("success"), false);
  const li = document.createElement("li");
  li.textContent = "Preview stopped.";
  $("steps").replaceChildren(li);
});

fetch("/api/health").then(r => r.json()).then(h => {
  show($("tokenRow"), h.token_required);
  if (h.lab_mode) {
    const p = document.createElement("p");
    p.className = "warn";
    p.textContent = "Lab mode is ON: private/loopback destination IPs are allowed.";
    document.querySelector(".lead").after(p);
  }
}).catch(() => {});
