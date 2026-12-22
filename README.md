# copilot-day-amdocs

Password-encrypted static hosting. `index.html` is a public unlock form;
`content.enc.json` contains only ciphertext and public encryption parameters.
The original HTML and password must never enter this repository or its history.

## Protection and limitations

AES-256-GCM authenticates the page with a 128-bit tag. PBKDF2-SHA256 uses
600,000 iterations and a fresh random 32-byte salt for each build; encryption
uses a fresh random 12-byte IV and versioned authenticated context.
Decryption uses native browser Web Crypto over HTTPS. The original document
runs at the same URL after unlocking, retaining inline scripts, relative URLs
and hash navigation. Reloading requires the password again.

No password or decryption key is written to URLs, logs or browser storage by
the wrapper. Browser/password-manager behavior is outside the wrapper's control.
JavaScript cannot guarantee erasure of all in-memory string copies.

This is not server authentication: anyone can download the ciphertext and
guess passwords offline. A long, unique passphrase is strongly recommended;
short or predictable passwords remain vulnerable despite the KDF. Anyone who
unlocks can save or share the plaintext. Previously downloaded pages and old
ciphertext cannot be revoked by changing the password or deleting the site.
External resources referenced by the original page are not protected by this
wrapper and may make requests after unlocking.

## Safe regeneration

Requires Node.js 22+ and Python 3; no package installation is needed.
Keep source HTML in private storage **outside this checkout**. In a local
interactive terminal run:

```sh
python3 scripts/encrypt.py /absolute/private/path/source.html
node --test test/crypto.test.mjs
```

The password is entered twice without echo and passed to Node through an
anonymous stdin pipe, never as a command-line argument or environment variable.
Do not use shell literals, command history, temporary password files, or CI
logs for secrets. The generator checks byte-for-byte decryption and rejection
of an incorrect password before writing `content.enc.json`.

Review the tracked files and complete Git history for accidental source,
passwords or private text before publishing. Commit only the encrypted output,
public wrapper, tooling and documentation. Never add the original page, a
plaintext backup, build inputs containing secrets or source maps.

## Hosting

Serve this branch's root with GitHub Pages; `.nojekyll` preserves static files.
All wrapper URLs are relative, including at `/copilot-day-amdocs/`. The
intended URL is `https://tovik.ai/copilot-day-amdocs/`. Repository/domain and
Pages activation are managed separately; regeneration does not enable Pages.
Local preview requires an HTTP server on localhost, not a `file:` URL.
