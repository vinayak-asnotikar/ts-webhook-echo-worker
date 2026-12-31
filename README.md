# ts-webhook-echo-worker

A minimal, zero-runtime-dependency **Cloudflare Worker** written in **TypeScript** that verifies **HMAC-SHA256** webhook signatures using the native Web Crypto API (`crypto.subtle`) and returns sanitized payload inspection diagnostics.

Useful when testing integrations with GitHub, WhatsApp Cloud API, Stripe-like webhooks, or internal CRM event streams without sending sensitive payloads to third-party webhook testing sites.

## Endpoints
- `GET /` - Service info and endpoint overview
- `GET /health` - Lightweight JSON health check
- `POST /echo` - Inspects headers (with Authorization/Cookie masked), payload size, and parsed JSON
- `POST /verify` - Verifies `X-Hub-Signature-256` (or `X-Webhook-Signature`) using constant-time comparison against `env.WEBHOOK_SECRET`

## Quick Start
```bash
npm install
cp .dev.vars.example .dev.vars

# Run unit tests (HMAC signing & constant-time verify)
npm test

# Run locally on Cloudflare Wrangler
npm run dev
```

## Example Verification Request
```bash
curl -X POST http://127.0.0.1:8787/echo \
  -H "Content-Type: application/json" \
  -d '{"event":"order.created","id":"ord_101"}'
```
