import test from "node:test";
import assert from "node:assert/strict";
import { handleRequest, clearCache } from "../src/worker.js";

const FIXTURES = {
  stats: {
    victims_total: 2,
    onions_total: 2,
    onions_up: 1,
    latest_probe_date: "2026-12-17",
    groups_total: 2,
    groups_active: 1,
    status_transitions: 1,
  },
  victims: [
    {
      id: "v1",
      source: "crawl:qilin",
      title: "Commonwealth Community Bank",
      group_name: "qilin",
      sector: "Banking",
      country: "US",
      domain: "ccbank.example",
      date: "2026-12-17",
      url: "http://example.onion/1",
      note: "Banking victim",
    },
    {
      id: "v2",
      source: "ransomware.live",
      title: "Acme Insurance Co",
      group_name: "akira",
      sector: "Insurance",
      country: "CA",
      domain: "acme.example",
      date: "2026-12-16",
      url: "http://example.onion/2",
      note: "Insurance victim",
    },
  ],
  onions: [
    {
      onion_url: "http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
      operator: "qilin",
      site_name: "Qilin Blog",
      reachability: "up",
      last_checked: "2026-12-17",
    },
    {
      onion_url: "http://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion",
      operator: "akira",
      site_name: "",
      reachability: "down",
      last_checked: "2026-12-17",
    },
  ],
  changes: [
    {
      onion_url: "http://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion",
      operator: "akira",
      old_status: "up",
      new_status: "down",
      checked_date: "2026-12-17",
      recorded_at: "2026-12-17T06:00:00Z",
    },
  ],
  groups: [
    { group_name: "qilin", site_title: "Qilin blog", active: "yes", victim_count: 2419, mirrors_up: 1 },
    { group_name: "oldgroup", site_title: "", active: "no", victim_count: 10, mirrors_up: 0 },
  ],
};

function makeFakeFetch() {
  let calls = 0;
  const fn = async (url) => {
    calls++;
    const name = url.split("/").pop().replace(".json", "");
    if (!FIXTURES[name]) return new Response("not found", { status: 404 });
    return new Response(JSON.stringify(FIXTURES[name]), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };
  fn.getCalls = () => calls;
  return fn;
}

function mcpPost(body, headers = {}) {
  return new Request("https://darkwebscan-mcp.example.workers.dev/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

test("GET /health returns service metadata", async () => {
  const res = await handleRequest(new Request("https://darkwebscan-mcp.example.workers.dev/health"));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.service, "darkwebscan-mcp");
  assert.ok(data.tools.includes("search_victims"));
});

test("MCP initialize, notifications/initialized, and tools/list", async () => {
  const initRes = await handleRequest(
    mcpPost({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } })
  );
  assert.equal(initRes.status, 200);
  const initJson = await initRes.json();
  assert.equal(initJson.result.protocolVersion, "2025-03-26");
  assert.equal(initJson.result.serverInfo.name, "darkwebscan-mcp");

  const notifRes = await handleRequest(mcpPost({ jsonrpc: "2.0", method: "notifications/initialized" }));
  assert.equal(notifRes.status, 202);

  const listRes = await handleRequest(mcpPost({ jsonrpc: "2.0", id: 2, method: "tools/list" }));
  const listJson = await listRes.json();
  assert.equal(listJson.result.tools.length, 5);
});

test("tools/call search_victims, list_onions, list_groups, recent_status_changes, get_stats + cache", async () => {
  clearCache();
  const fakeFetch = makeFakeFetch();

  const r1 = await handleRequest(
    mcpPost({
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "search_victims", arguments: { query: "bank", sector: "banking" } },
    }),
    {},
    fakeFetch
  );
  const j1 = await r1.json();
  assert.equal(j1.result.isError, false);
  assert.equal(j1.result.structuredContent.total, 1);
  assert.equal(j1.result.structuredContent.items[0].title, "Commonwealth Community Bank");

  // Second call hits in-isolate cache
  await handleRequest(
    mcpPost({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "search_victims", arguments: { query: "insurance" } },
    }),
    {},
    fakeFetch
  );
  assert.equal(fakeFetch.getCalls(), 1);

  const rOnions = await handleRequest(
    mcpPost({
      jsonrpc: "2.0",
      id: 12,
      method: "tools/call",
      params: { name: "list_onions", arguments: { status: "up" } },
    }),
    {},
    fakeFetch
  );
  assert.equal((await rOnions.json()).result.structuredContent.total, 1);

  const rGroups = await handleRequest(
    mcpPost({
      jsonrpc: "2.0",
      id: 13,
      method: "tools/call",
      params: { name: "list_groups", arguments: { active_only: true } },
    }),
    {},
    fakeFetch
  );
  assert.equal((await rGroups.json()).result.structuredContent.total, 1);

  const rChanges = await handleRequest(
    mcpPost({
      jsonrpc: "2.0",
      id: 14,
      method: "tools/call",
      params: { name: "recent_status_changes", arguments: { limit: 5 } },
    }),
    {},
    fakeFetch
  );
  assert.equal((await rChanges.json()).result.structuredContent.total, 1);

  const rStats = await handleRequest(
    mcpPost({
      jsonrpc: "2.0",
      id: 15,
      method: "tools/call",
      params: { name: "get_stats", arguments: {} },
    }),
    {},
    fakeFetch
  );
  assert.equal((await rStats.json()).result.structuredContent.onions_up, 1);
});

test("Error handling, optional MCP_API_KEY auth, notifications, and GET/DELETE /mcp 405", async () => {
  const r405 = await handleRequest(new Request("https://darkwebscan-mcp.example.workers.dev/mcp", { method: "GET" }));
  assert.equal(r405.status, 405);
  assert.equal(r405.headers.get("allow"), "POST, OPTIONS");

  const rDel = await handleRequest(new Request("https://darkwebscan-mcp.example.workers.dev/mcp", { method: "DELETE" }));
  assert.equal(rDel.status, 405);
  assert.equal(rDel.headers.get("allow"), "POST, OPTIONS");

  // Notification for known method returns 202
  const rNotif = await handleRequest(mcpPost({ jsonrpc: "2.0", method: "ping" }));
  assert.equal(rNotif.status, 202);

  // Client JSON-RPC response returns 202
  const rClientResp = await handleRequest(mcpPost({ jsonrpc: "2.0", id: 99, result: {} }));
  assert.equal(rClientResp.status, 202);

  const rBadJson = await handleRequest(mcpPost("{not-json"));
  assert.equal(rBadJson.status, 400);
  assert.equal((await rBadJson.json()).error.code, -32700);

  const rTooBig = await handleRequest(mcpPost("x".repeat(70000)));
  assert.equal(rTooBig.status, 413);

  const rUnknownTool = await handleRequest(
    mcpPost({ jsonrpc: "2.0", id: 20, method: "tools/call", params: { name: "nope", arguments: {} } })
  );
  assert.equal((await rUnknownTool.json()).error.code, -32602);

  const rBadArgs = await handleRequest(
    mcpPost({ jsonrpc: "2.0", id: 201, method: "tools/call", params: { name: "search_victims", arguments: ["bad"] } })
  );
  assert.equal((await rBadArgs.json()).error.code, -32602);

  const rBadBool = await handleRequest(
    mcpPost({ jsonrpc: "2.0", id: 202, method: "tools/call", params: { name: "list_groups", arguments: { active_only: "false" } } }),
    {},
    makeFakeFetch()
  );
  assert.equal((await rBadBool.json()).result.isError, true);

  const rUnauth = await handleRequest(
    mcpPost({ jsonrpc: "2.0", id: 21, method: "ping" }),
    { MCP_API_KEY: "secret123" }
  );
  assert.equal(rUnauth.status, 401);
  assert.equal(rUnauth.headers.get("www-authenticate"), "Bearer");

  const rAuth = await handleRequest(
    mcpPost({ jsonrpc: "2.0", id: 22, method: "ping" }, { Authorization: "Bearer secret123" }),
    { MCP_API_KEY: "secret123" }
  );
  assert.equal(rAuth.status, 200);
});
