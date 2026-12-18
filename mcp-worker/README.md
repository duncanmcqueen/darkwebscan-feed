# DarkWebScan Remote MCP Server (Cloudflare Worker)

Stateless, read-only **MCP Streamable HTTP** server (`POST /mcp`) running on Cloudflare Workers' free tier (100,000 requests/day), backed by the auto-updated GitHub Pages JSON feed at `https://duncanmcqueen.github.io/darkwebscan-feed/data/`.

## Exposed MCP Tools

- `get_stats` — headline counts, source/sector breakdown, latest probe date, and filter values
- `search_victims(query, sector, group, source, limit, offset)` — search victims & breach records
- `list_onions(query, status, limit, offset)` — search probed `.onion` leak sites (always with probe date)
- `recent_status_changes(limit)` — recent `up` ↔ `down` onion transitions
- `list_groups(query, active_only, limit, offset)` — search tracked ransomware groups

## One-Time Setup (GitHub Actions Auto-Deploy)

1. In Cloudflare Dashboard (**My Profile → API Tokens → Create Token**), use the **Edit Cloudflare Workers** template and copy the token + your **Account ID**.
2. In GitHub (`duncanmcqueen/darkwebscan-feed` → **Settings → Secrets and variables → Actions**), add two repository secrets:
   - `CLOUDFLARE_API_TOKEN`
   - `CLOUDFLARE_ACCOUNT_ID`
3. Trigger the **Deploy DarkWebScan MCP Worker** workflow under the **Actions** tab (or push any edit under `mcp-worker/`).
4. Your live MCP endpoint will be:
   ```
   https://darkwebscan-mcp.<your-subdomain>.workers.dev/mcp
   ```

*(Alternatively, deploy directly from your terminal with `cd mcp-worker && npx wrangler deploy`.)*

## Optional Auth

The endpoint is read-only and public by default. To restrict access with a bearer token:

```bash
npx wrangler secret put MCP_API_KEY
```

Clients then pass `Authorization: Bearer <token>`.

## Local Tests

```bash
node --test mcp-worker/test/worker.test.js
```
