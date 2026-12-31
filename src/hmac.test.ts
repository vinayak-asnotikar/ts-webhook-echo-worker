import assert from "node:assert/strict";
import test from "node:test";
import { signHmacSha256, timingSafeEqualHex, verifyHmacSha256 } from "./hmac.js";

test("signs and verifies valid HMAC-SHA256 webhook payloads", async () => {
  const secret = "test_secret_123";
  const payload = JSON.stringify({ event: "invoice.paid", id: 42 });
  const sig = await signHmacSha256(secret, payload);

  assert.ok(sig.startsWith("sha256="));
  assert.equal(await verifyHmacSha256(secret, payload, sig), true);
  assert.equal(await verifyHmacSha256(secret, payload + "tampered", sig), false);
  assert.equal(await verifyHmacSha256("wrong_secret", payload, sig), false);
});

test("timingSafeEqualHex rejects mismatched lengths and values", () => {
  assert.equal(timingSafeEqualHex("abc123", "abc123"), true);
  assert.equal(timingSafeEqualHex("abc123", "abc124"), false);
  assert.equal(timingSafeEqualHex("abc", "abcd"), false);
});
