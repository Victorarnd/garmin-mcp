/**
 * Garmin Connect MCP server on Cloudflare Workers — single-owner token mode.
 *
 * Fork change: the original OAuth 2.1 + Cloudflare Access gate needs a Zero
 * Trust plan (which asks for a payment card). This fork protects /mcp with one
 * long random secret, MCP_TOKEN, instead:
 *   - preferred: header `Authorization: Bearer <MCP_TOKEN>` on https://<host>/mcp
 *   - fallback (for clients that cannot send headers): https://<host>/mcp/<MCP_TOKEN>
 * Anything else gets 404, so the endpoint does not reveal itself.
 * The Garmin key stays a Worker secret and is never returned or logged.
 */
import { createMcpHandler } from "agents/mcp/server";
import { env } from "cloudflare:workers";
import { createServer } from "./mcp/server";

const MCP_ROUTE = "/mcp";
const mcpHandler = createMcpHandler(() => createServer(env), { route: MCP_ROUTE });

async function digest(value: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
}

/** Constant-time comparison of two secrets (compares their SHA-256 hashes). */
async function sameSecret(a: string, b: string): Promise<boolean> {
  const [x, y] = await Promise.all([digest(a), digest(b)]);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

const notFound = () => new Response("Not found", { status: 404 });

export default {
  async fetch(request, env, ctx) {
    const expected = env.MCP_TOKEN;
    // Fail closed: without a long token configured, nothing is served.
    if (!expected || expected.length < 32) return new Response("Server not configured", { status: 503 });

    const url = new URL(request.url);
    let presented = "";
    if (url.pathname === MCP_ROUTE) {
      const header = request.headers.get("Authorization") ?? "";
      if (header.startsWith("Bearer ")) presented = header.slice(7).trim();
    } else if (url.pathname.startsWith(`${MCP_ROUTE}/`)) {
      presented = decodeURIComponent(url.pathname.slice(MCP_ROUTE.length + 1));
    } else {
      return notFound();
    }
    if (!presented || !(await sameSecret(presented, expected))) return notFound();

    // Hand the MCP handler a clean request on /mcp (token removed from the path).
    url.pathname = MCP_ROUTE;
    const forwarded = new Request(url.toString(), request);
    forwarded.headers.delete("Authorization");
    return mcpHandler(forwarded, env, ctx);
  },
} satisfies ExportedHandler<Env>;
