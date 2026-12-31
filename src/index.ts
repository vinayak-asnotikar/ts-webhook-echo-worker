import { verifyHmacSha256 } from "./hmac";

export interface Env {
  APP_ENV?: string;
  WEBHOOK_SECRET?: string;
}

const SENSITIVE_HEADERS = new Set([
  "authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
]);

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function collectSafeHeaders(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    out[key] = SENSITIVE_HEADERS.has(key.toLowerCase()) ? "[REDACTED]" : value;
  });
  return out;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "GET" && pathname === "/health") {
      return jsonResponse({ status: "ok", env: env.APP_ENV ?? "production" });
    }

    if (request.method === "GET" && pathname === "/") {
      return jsonResponse({
        service: "ts-webhook-echo-worker",
        endpoints: [
          "GET /health",
          "POST /echo",
          "POST /verify (requires X-Hub-Signature-256 or X-Webhook-Signature)",
        ],
      });
    }

    if (request.method === "POST" && pathname === "/echo") {
      const rawBody = await request.text();
      let parsedJson: unknown = null;
      let isJson = false;
      try {
        parsedJson = JSON.parse(rawBody);
        isJson = true;
      } catch {
        // Non-JSON payload
      }
      return jsonResponse({
        received_at: new Date().toISOString(),
        method: request.method,
        bytes: new TextEncoder().encode(rawBody).length,
        is_json: isJson,
        headers: collectSafeHeaders(request.headers),
        body: isJson ? parsedJson : rawBody,
      });
    }

    if (request.method === "POST" && pathname === "/verify") {
      const secret = env.WEBHOOK_SECRET ?? "";
      if (!secret) {
        return jsonResponse(
          { verified: false, error: "WEBHOOK_SECRET is not configured on this worker" },
          500
        );
      }
      const sigHeader =
        request.headers.get("x-hub-signature-256") ??
        request.headers.get("x-webhook-signature") ??
        "";
      const rawBody = await request.text();
      const verified = await verifyHmacSha256(secret, rawBody, sigHeader);

      return jsonResponse(
        {
          verified,
          received_at: new Date().toISOString(),
          bytes: new TextEncoder().encode(rawBody).length,
        },
        verified ? 200 : 401
      );
    }

    return jsonResponse({ error: "Not found" }, 404);
  },
};
