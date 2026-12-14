#!/usr/bin/env node

const base = (process.env.API_BASE_URL || "").replace(/\/+$/, "");
const token = process.env.ADMIN_TOKEN;

function arg(name, fallback) {
  const index = process.argv.indexOf(name);
  return index >= 0 && process.argv[index + 1] !== undefined ? process.argv[index + 1] : fallback;
}

async function main() {
  if (!base || !token) {
    throw new Error("Set API_BASE_URL and ADMIN_TOKEN environment variables first.");
  }

  const [group, action] = process.argv.slice(2, 4);
  let path;
  let body;

  if (group === "create") {
    path = "/api/admin/keys/create";
    body = {
      plan: arg("--plan", "standard"),
      duration_sec: Number(arg("--duration", "86400")),
      count: Number(arg("--count", "1"))
    };
  } else if (group === "suspend" || group === "activate" || group === "delete") {
    path = `/api/admin/keys/${group}`;
    const key = process.argv[3];
    body = { key };
  } else if (group === "maintenance" && action === "global") {
    path = "/api/admin/maintenance/global";
    body = {
      enabled: arg("--enabled", "true") === "true",
      message: arg("--message", "The app is under maintenance."),
      seconds: Number(arg("--seconds", "9"))
    };
  } else if (group === "maintenance" && action === "version") {
    path = "/api/admin/maintenance/version";
    body = {
      version_code: Number(arg("--version", "1")),
      enabled: arg("--enabled", "true") === "true",
      message: arg("--message", "This version is under maintenance."),
      seconds: Number(arg("--seconds", "9"))
    };
  } else if (group === "maintenance" && action === "end") {
    const scope = arg("--scope", "global");
    path = "/api/admin/maintenance/end";
    body = { scope: scope === "global" ? "global" : Number(scope) };
  } else {
    console.log("Commands:");
    console.log("  create --plan 24h --duration 86400 --count 5");
    console.log("  suspend XXXX-XXXX-XXXX-XXXX");
    console.log("  activate XXXX-XXXX-XXXX-XXXX");
    console.log("  delete XXXX-XXXX-XXXX-XXXX");
    console.log("  maintenance global --enabled true --seconds 9 --message \"Text\"");
    console.log("  maintenance version --version 1 --enabled true --seconds 9");
    console.log("  maintenance end --scope global");
    console.log("  maintenance end --scope 1");
    process.exitCode = 2;
    return;
  }

  const response = await fetch(base + path, {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${token}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify(body)
  });
  const text = await response.text();
  let parsed;
  try { parsed = JSON.parse(text); } catch { parsed = { response: text }; }
  console.log(JSON.stringify(parsed, null, 2));
  if (!response.ok) process.exitCode = 1;
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
