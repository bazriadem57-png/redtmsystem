const $ = (id) => document.getElementById(id);
$("year").textContent = new Date().getFullYear();

async function request(path, method = "GET") {
  const response = await fetch(path, { method, headers: {"Content-Type":"application/json"} });
  if (!response.ok) throw new Error(`Request failed (${response.status})`);
  return response.json();
}
function render(data) {
  const running = !!data.running;
  $("statusPill").className = "status-pill " + (running ? "running" : "stopped");
  $("statusPill").querySelector("span").textContent = running ? "RUNNING" : "STOPPED";
  $("statusText").textContent = running ? "Service is running" : "Ready to start";
  $("startedAt").textContent = running && data.started_at ? "Started: " + new Date(data.started_at).toLocaleString() : "No active session";
  $("startBtn").disabled = running;
  $("stopBtn").disabled = !running;
  const logs = data.logs || [];
  $("logs").innerHTML = logs.length ? logs.map(x =>
    `<div class="log-row"><span class="log-time">${escapeHtml(x.time)}</span><span class="log-message">${escapeHtml(x.message)}</span></div>`
  ).join("") : '<div class="empty">No events yet. Start the demo service to see activity.</div>';
}
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
$("startBtn").addEventListener("click", async () => {
  $("startBtn").disabled = true;
  try { await request("/api/start", "POST"); await refresh(); }
  catch(e) { alert(e.message); }
});
$("stopBtn").addEventListener("click", async () => {
  $("stopBtn").disabled = true;
  try { await request("/api/stop", "POST"); await refresh(); }
  catch(e) { alert(e.message); }
});
async function refresh() {
  try { render(await request("/api/status")); }
  catch(e) { $("statusText").textContent = "Backend unavailable"; }
}
refresh();
setInterval(refresh, 3000);
