import { decryptEnvelope, parseEnvelope } from "./crypto.mjs";

const form = document.querySelector("form");
const input = document.querySelector("#password");
const button = document.querySelector("button");
const status = document.querySelector("#status");

function report(message) {
  status.textContent = message;
}

if (!window.isSecureContext || !globalThis.crypto?.subtle) {
  report("Secure decryption is unavailable. Open this site over HTTPS in a current browser.");
  input.disabled = true;
  button.disabled = true;
} else {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    let password = input.value;
    input.value = "";
    input.disabled = true;
    button.disabled = true;
    form.setAttribute("aria-busy", "true");
    report("Unlocking...");
    try {
      let envelope;
      try {
        const response = await fetch("./content.enc.json", { cache: "no-store" });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        envelope = await response.json();
      } catch {
        throw new Error("The encrypted page could not be loaded. Check your connection and reload. If this continues, contact the site owner.");
      }
      parseEnvelope(envelope);
      let plaintext;
      try {
        plaintext = await decryptEnvelope(envelope, password);
      } catch (error) {
        if (error.name === "OperationError") {
          throw new Error("Unable to unlock. Check the password and try again.");
        }
        throw new Error("Your browser could not decrypt this page. Use a current browser over HTTPS.");
      } finally {
        password = "";
      }
      let html;
      try {
        html = new TextDecoder("utf-8", { fatal: true }).decode(plaintext);
      } catch {
        throw new Error("The decrypted page is not valid UTF-8. Contact the site owner.");
      } finally {
        new Uint8Array(plaintext).fill(0);
      }
      // Replace at the same URL so scripts, relative links and hash navigation work.
      document.open();
      document.write(html);
      document.close();
    } catch (error) {
      report(error.message);
      input.disabled = false;
      button.disabled = false;
      form.removeAttribute("aria-busy");
      input.focus();
    } finally {
      password = "";
    }
  });
}
