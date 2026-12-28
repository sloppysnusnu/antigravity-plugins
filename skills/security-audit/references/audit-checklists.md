# Security Audit Checklists & Sink/Guard Matrix

Use this reference on demand during Step 4 of [SKILL.md](../SKILL.md).

## 1. Core Attack-Class Sink & Guard Matrix

| Class (CWE) | High-Risk Sinks / Anti-Patterns | Required Live-Path Guard |
| --- | --- | --- |
| **AuthN & Session** (CWE-287, CWE-798) | Plaintext/MD5/SHA-1 passwords; `==` on tokens/HMACs; JWT `alg: none` or unverified decode; cookies missing `HttpOnly`/`Secure`/`SameSite` | Argon2id/bcrypt/scrypt; `hmac.compare_digest` / `crypto.timingSafeEqual`; allowlist JWT `alg` + verify `sig`/`exp`/`aud`/`iss`; server-side session revocation |
| **AuthZ / IDOR / BOLA** (CWE-862, CWE-863) | Route trusts client `user_id`/`role`/`tenant_id`; middleware attached to some routes but missing on sibling/batch/export routes | Default-deny authz check bound to authenticated principal + explicit object ownership & tenant filter in every data query |
| **SQL / Command Injection** (CWE-89, CWE-78) | f-string/template SQL; `subprocess.*(..., shell=True)`; `os.system`; `child_process.exec`/`execSync`; PowerShell `Invoke-Expression` (`iex`) | Parameterized queries / bound params; argv list (`shell=False`) with allowlisted commands & `--` option terminator |
| **XSS / Template Injection** (CWE-79) | `.innerHTML`, `.outerHTML`, `document.write`, React `dangerouslySetInnerHTML`, unescaped server templates, raw inline `</script` | Text nodes (`textContent`), auto-escaping templates, strict CSP (`default-src 'none'` / nonces), escape `</script` as `<\/script` when inlining JS |
| **SSRF** (CWE-918) | Server fetches user-supplied URLs (webhooks, previews, imports, PDF/image renderers) with open redirects or pre-DNS string filters | Allowlist `https://` + target hosts; resolve DNS once and reject loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0/8`, `::`), link-local/metadata (`169.254.0.0/16` incl. `169.254.169.254`/`169.254.170.2`, `fe80::/10`), CGNAT (`100.64.0.0/10`), RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), RFC 4193 (`fc00::/7`), and IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`); disable or re-validate redirects |
| **Deserialization** (CWE-502) | Python `pickle`/`marshal`/`shelve`/`yaml.load()` without `SafeLoader`; Java `ObjectInputStream`/unrestricted SnakeYAML/XStream; PHP `unserialize()`; JS `eval`/`node-serialize` | Replace with JSON or schema-validated data formats; if unavoidable, enforce strict class allowlist + cryptographic MAC verification prior to deserializing |
| **Cryptography & TLS** (CWE-327, CWE-295) | AES-ECB; static/zero/reused IV or GCM/CTR nonce; `random`/`Math.random` for tokens; `verify=False`, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `InsecureSkipVerify: true` | AEAD (AES-GCM / ChaCha20-Poly1305) with fresh CSPRNG nonce per message; `secrets`/`crypto.randomBytes`; enforce TLS cert + hostname validation using proper CA trust store |

## 2. Windows-Specific Security Pitfalls

### Path Traversal, Symlinks & NTFS Junctions (CWE-22, CWE-59)
- **Junction blind spot**: `os.path.islink()` / `Path.is_symlink()` return `False` for Windows NTFS directory junctions (`mklink /J`). On Python 3.12+, check **both** `os.path.islink(p)` and `os.path.isjunction(p)` (or `Path.is_symlink()` / `Path.is_junction()`).
- **Canonicalization + containment**: lexical checks (`is_relative_to`, `commonpath`, `startswith`) do not follow filesystem reparse points and fail on prefix collisions (`C:\app` vs `C:\app2`). Resolve both base and target (`Path.resolve()`), check `target.is_relative_to(base)`, and inspect path segments for symlinks/junctions.
- **Windows path syntax quirks**:
  - Backslash `\` and forward slash `/` are both separators; filters matching only `../` miss `..\` and `\..\`.
  - **UNC paths** (`\\attacker\share\file`) trigger outbound SMB connections and leak Net-NTLM hashes.
  - **Device namespaces** (`\\.\`, `\\?\`) bypass path normalization and can target raw devices or named pipes.
  - **Drive-relative paths** (`C:foo.txt`) resolve against the process's per-drive CWD.
  - **Reserved device names** (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, plus superscript variants `COM¹`–`COM³`, `LPT¹`–`LPT³`) and **NTFS Alternate Data Streams** (`file.txt:stream`) can bypass extension/name checks.
- **TOCTOU on privileged services**: never recursively delete/write inside user-writable directories (`%TEMP%`, shared `ProgramData` subdirs) without reparse-point protection.

### Localhost HTTP Bridges, CSRF, DNS Rebinding & Named Pipes
- **Loopback is not browser-isolated**: any visited webpage can send `fetch()`/form requests to `http://127.0.0.1:<port>` or `http://localhost:<port>`.
  - Reject any request with a disallowed/present `Origin` header (`403`).
  - Validate `Host` header strictly against `127.0.0.1` / `localhost` / `[::1]` (after stripping optional `:<port>`) to block **DNS rebinding** (`403`).
  - Require `Content-Type: application/json` (or custom header / per-session random bearer token in an ACL-restricted file) on state-changing routes (`415`) and enforce request body size limits (`413`).
- **Named pipes (`\\.\pipe\...`)**: audit SDDL/ACLs for `Everyone` or `Authenticated Users` write access; if a privileged service calls `ImpersonateNamedPipeClient`, verify it validates all inputs and drops/reverts privilege appropriately.

## 3. Secrets, Supply-Chain & CI/CD Hygiene
- **Secrets (CWE-798)**:
  - Check working tree **and** git history (`git log -p` / `gitleaks git` / `gitleaks dir`), `.env*`, CI logs, and test fixtures.
  - Verify `.gitignore` excludes `.env`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*`.
- **Dependencies & Lockfiles**:
  - Inspect lockfile diffs (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `uv.lock`, `Cargo.lock`, `go.sum`) for unexpected registry URLs, downgraded hashes, or newly added transitive packages.
  - Require deterministic installs in CI (`npm ci`, `pip install --require-hashes`, `cargo build --locked`).
  - Audit lifecycle hooks (`preinstall`, `install`, `postinstall` in `package.json`; `setup.py` execution; `build.rs`).
- **GitHub Actions / CI Pipelines**:
  - Pin third-party `uses:` actions to immutable 40-char commit SHAs (not mutable `@v4`/`@main` tags).
  - Set least-privilege `permissions:` (default `contents: read`).
  - Flag `pull_request_target` combined with checkout of PR head code (`github.event.pull_request.head.sha` / `head.ref`).
  - Flag untrusted `${{ github.event.* }}` expressions interpolated directly inside `run:` shell scripts (pass via `env:` instead).
- **Agent / MCP Config Hygiene**: Route `.cursor/rules`, `CLAUDE.md`, skill files, `hooks.json`, and `mcp_config.json` audits to `mcp-agent-security`.

## 4. Live-Path Verification Checklist
1. **Entrypoint-to-sink trace**: locate the actual route/command/handler registration, not just the helper function.
2. **Negative test**: send/simulate an unauthenticated, cross-tenant, traversal, or malformed request through the live handler and confirm rejection (`401`/`403`/`400`/`413`/`415`).
3. **Sibling sweep**: grep for every sibling route, parser, subprocess call, or workflow file using the same pattern.
4. **Evidence tag**: mark each finding `VERIFIED` (direct code trace + live test/command) or `UNVERIFIED` (state exact missing check).
