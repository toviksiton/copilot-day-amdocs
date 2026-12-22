export const ITERATIONS = 600_000;
const AAD = new TextEncoder().encode("encrypted-static-site:v1");

function decode(value) {
  if (typeof value !== "string" || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new Error("The encrypted site contains invalid data. Contact the site owner.");
  }
  return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
}

export function parseEnvelope(envelope) {
  if (
    !envelope || envelope.version !== 1 ||
    envelope.algorithm !== "AES-256-GCM" ||
    envelope.kdf !== "PBKDF2-SHA256" ||
    envelope.iterations !== ITERATIONS
  ) {
    throw new Error("This encrypted site format is unsupported. Contact the site owner.");
  }
  const salt = decode(envelope.salt);
  const iv = decode(envelope.iv);
  const ciphertext = decode(envelope.ciphertext);
  if (salt.length !== 32 || iv.length !== 12 || ciphertext.length < 16) {
    throw new Error("The encrypted site is incomplete. Contact the site owner.");
  }
  return { salt, iv, ciphertext };
}

export async function deriveKey(password, salt) {
  const bytes = new TextEncoder().encode(password);
  try {
    const material = await crypto.subtle.importKey("raw", bytes, "PBKDF2", false, ["deriveKey"]);
    return await crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations: ITERATIONS },
      material,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } finally {
    bytes.fill(0);
  }
}

export async function decryptEnvelope(envelope, password) {
  const { salt, iv, ciphertext } = parseEnvelope(envelope);
  const key = await deriveKey(password, salt);
  return crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: AAD, tagLength: 128 },
    key,
    ciphertext,
  );
}

export async function encryptContent(content, password) {
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: AAD, tagLength: 128 },
    key,
    content,
  );
  const encode = (bytes) => {
    let binary = "";
    for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
    return btoa(binary);
  };
  return {
    version: 1,
    algorithm: "AES-256-GCM",
    kdf: "PBKDF2-SHA256",
    iterations: ITERATIONS,
    salt: encode(salt),
    iv: encode(iv),
    ciphertext: encode(ciphertext),
  };
}
