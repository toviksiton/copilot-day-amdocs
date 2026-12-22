import test from "node:test";
import assert from "node:assert/strict";
import { createDecipheriv, pbkdf2Sync } from "node:crypto";
import { encryptContent, decryptEnvelope, parseEnvelope } from "../crypto.mjs";

const source = new TextEncoder().encode("<!doctype html><title>Test fixture</title><p>Non-ASCII: \u00e9</p>");
const password = "test-only-not-a-site-password";

test("round trip, independent Node decryption, wrong password, and authenticated tamper rejection", async () => {
  const envelope = await encryptContent(source, password);
  assert.deepEqual(new Uint8Array(await decryptEnvelope(envelope, password)), source);
  const { salt, iv, ciphertext } = parseEnvelope(envelope);
  const key = pbkdf2Sync(password, salt, 600_000, 32, "sha256");
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(Buffer.from("encrypted-static-site:v1"));
  decipher.setAuthTag(ciphertext.slice(-16));
  const decoded = Buffer.concat([decipher.update(ciphertext.slice(0, -16)), decipher.final()]);
  assert.deepEqual(decoded, Buffer.from(source));
  await assert.rejects(decryptEnvelope(envelope, "incorrect"), { name: "OperationError" });
  ciphertext[0] ^= 1;
  await assert.rejects(
    decryptEnvelope({ ...envelope, ciphertext: Buffer.from(ciphertext).toString("base64") }, password),
    { name: "OperationError" },
  );
  const second = await encryptContent(source, password);
  assert.notEqual(envelope.salt, second.salt);
  assert.notEqual(envelope.iv, second.iv);
  assert.notEqual(envelope.ciphertext, second.ciphertext);
});

test("rejects unsupported or malformed envelopes before key derivation", async () => {
  const envelope = await encryptContent(source, password);
  for (const change of [
    { iterations: 1 }, { version: 2 }, { salt: "invalid!" },
    { iv: "" }, { ciphertext: "" }, { kdf: "unknown" },
  ]) {
    assert.throws(() => parseEnvelope({ ...envelope, ...change }));
  }
});
