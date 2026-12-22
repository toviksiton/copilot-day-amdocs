import { readFile, writeFile, realpath } from "node:fs/promises";
import { resolve, relative, isAbsolute } from "node:path";
import { fileURLToPath } from "node:url";
import { timingSafeEqual } from "node:crypto";
import { decryptEnvelope, encryptContent } from "../crypto.mjs";

async function main() {
  if (process.argv.length !== 3 || process.stdin.isTTY) {
    throw new Error("Usage: supply a password on stdin and run node scripts/encrypt.mjs /private/path/source.html");
  }
  const root = await realpath(fileURLToPath(new URL("..", import.meta.url)));
  const sourcePath = await realpath(resolve(process.argv[2]));
  const sourceRelative = relative(root, sourcePath);
  if (sourceRelative !== ".." && !sourceRelative.startsWith("../") && !isAbsolute(sourceRelative)) {
    throw new Error("Keep the original HTML outside this public repository.");
  }
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const secret = Buffer.concat(chunks);
  let password = secret.toString("utf8").replace(/\r?\n$/, "");
  secret.fill(0);
  for (const chunk of chunks) chunk.fill(0);
  if (!password) throw new Error("A nonempty password is required on stdin.");
  const source = await readFile(sourcePath);
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(source);
    const envelope = await encryptContent(source, password);
    const decrypted = Buffer.from(await decryptEnvelope(envelope, password));
    if (!timingSafeEqual(source, decrypted)) throw new Error("Round-trip verification failed.");
    decrypted.fill(0);
    let rejected = false;
    try {
      await decryptEnvelope(envelope, `${password}\u0000incorrect`);
    } catch (error) {
      if (error.name !== "OperationError") throw error;
      rejected = true;
    }
    if (!rejected) throw new Error("Wrong-password verification failed.");
    await writeFile(new URL("../content.enc.json", import.meta.url), `${JSON.stringify(envelope)}\n`);
    console.log("Encrypted output written. Exact source round-trip and wrong-password rejection verified.");
  } finally {
    password = "";
    source.fill(0);
  }
}

main().catch((error) => {
  console.error(`Encryption failed: ${error.message}`);
  process.exitCode = 1;
});
