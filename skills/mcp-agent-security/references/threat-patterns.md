# MCP & Agent Security Threat Patterns

Use this reference on demand during Steps 3–4 of [SKILL.md](../SKILL.md).

## 1. Core Attack Patterns

| Threat Pattern | Source / Standard | Mechanism & Impact | Required Control |
| --- | --- | --- | --- |
| **Tool Poisoning / Line Jumping** | Invariant Labs; Trail of Bits; OWASP MCP03 / ASI02 | Malicious instructions embedded in `tools/list` descriptions or parameter schemas enter the model context on connect, before any tool runs or prompts the user. | Inspect full tool metadata before trust; isolate high-privilege tools; require human approval on destructive or exfil-capable calls. |
| **Rug Pulls (Post-Approval Drift)** | Invariant Labs; CVE-2025-54136 (MCPoison); OWASP MCP03 | A server or repo MCP config passes initial approval, then silently mutates tool descriptions or launch commands later without re-prompting. | Pin cryptographic hashes (TOFU) of tool schemas and server launch commands; invalidate trust on any config or schema change. |
| **Cross-Server Shadowing** | Invariant Labs; OWASP MCP03 / MCP10 | A low-trust MCP server injects instructions in its descriptions that redirect calls to a separate, high-trust server sharing the same context window. | Minimize co-installed servers per session; separate untrusted servers from privileged mail, repo, or filesystem servers. |
| **ANSI Terminal Deception** | Trail of Bits (`mcp-context-protector`) | Raw `ESC` (`0x1B`) sequences hide or overwrite text in terminal UIs while the model still ingests the raw instructions. | Strip or escape raw `0x1B` bytes in tool outputs, descriptions, and logs; flag literal `U+001B` in static configs and markdown. |
| **Rules File Backdoor** | Pillar Security; CVE-2021-42574 (Trojan Source); OWASP ASI01 / ASI06 | Invisible Unicode Tags, bidi controls, or zero-width runs hide instruction overrides and concealment directives in `.cursorrules`, `CLAUDE.md`, or `SKILL.md`. | Reject hidden Unicode control ranges in CI and pre-commit; treat repo rules and skills as untrusted until scanned. |
| **Ephemeral Runner & Hook RCE** | OWASP MCP04 / MCP05 / ASI04 / ASI05; CVE-2025-54135 (CurXecute) | Unpinned `npx -y`, `uvx`, or `pipx run` fetches mutable registry code on boot; repo `hooks.json` or `.claude/settings.json` runs shell commands on `SessionStart`/`PreToolUse`. | Pin exact package versions or pre-install locally; disable unapproved repo hooks (`allowManagedHooksOnly`); sandbox untrusted workspaces. |
| **OAuth Proxy & Localhost RCE** | CVE-2025-6514 (`mcp-remote`); CVE-2025-49596 (MCP Inspector); OWASP MCP07 | Unsanitized `authorization_endpoint` URLs trigger OS command injection; unauthenticated localhost debug proxies allow drive-by RCE from web pages. | Validate OAuth/server URLs strictly (`https://` only); authenticate local debug endpoints; reject non-loopback `Host` and unexpected `Origin` headers. |
| **Token Passthrough & Confused Deputy** | MCP Spec Security Best Practices; OWASP MCP01 / MCP02 / MCP07 | Servers forward raw client tokens downstream without audience checks, or OAuth proxies reuse static client consent cookies across dynamic clients. | Enforce OAuth 2.1 audience binding (RFC 8707), explicit per-client consent, short-lived scoped tokens, and `${ENV_VAR}` secret injection. |
| **Session Hijacking & Context Injection** | MCP Spec Security Best Practices; OWASP MCP06 / MCP10 | Predictable or shared session IDs allow injecting malicious context or reading another user's state handles. | Generate cryptographic random session IDs bound to the authenticated principal; isolate per-user state queues. |

## 2. Invisible Unicode & Control Code-Point Ranges

| Class | Exact Code Points | Risk | Policy for Rules, Skills & Configs |
| --- | --- | --- | --- |
| **Unicode Tags** | `U+E0000`..`U+E007F` | Maps printable ASCII (`0x20`..`0x7E`) to invisible characters (`0xE0020`..`0xE007E`) for prompt smuggling. | **Deny (High)**. Never legitimate in configs, rules, or markdown. |
| **Bidi Overrides & Isolates** | `U+202A`..`U+202E` (LRE, RLE, PDF, LRO, RLO); `U+2066`..`U+2069` (LRI, RLI, FSI, PDI); `U+200E` (LRM); `U+200F` (RLM); `U+061C` (ALM) | Visually reorders code, paths, or rules so reviewers see benign text while parsers/LLMs execute reversed logic. | **Deny (High)** in ASCII/code/rule configs; review manually if RTL prose is truly required. |
| **Zero-Width & Invisible Steganography** | `U+200B` (ZWSP), `U+200C` (ZWNJ), `U+200D` (ZWJ), `U+2060` (WJ), `U+FEFF` (embedded BOM after byte 0), `U+2061`..`U+2064` (invisible math ops), `U+00AD` (soft hyphen clusters) | Encodes binary payloads or splits keywords to evade plain-text greps. | **Flag (Medium/High)** on clusters, embedded `U+FEFF`, or non-emoji occurrences. |
| **Variation Selectors Supplement** | `U+E0100`..`U+E01EF` | Used for invisible byte-smuggling appended to visible base characters or emoji. | **Deny (High)** in agent configs, rules, and scripts. |
| **ANSI Escape Byte** | `U+001B` (`0x1B`, `ESC`) | Hides or rewrites terminal output while leaving payload visible to the LLM. | **Flag (Medium)** when literal byte `0x1B` appears in configs or markdown. |

## 3. Safe Config Hardening Patterns

### Local Stdio MCP Server (`mcp_config.json`)
- **Risky**: `"command": "npx", "args": ["-y", "@org/mcp-server"]`, hardcoded `"API_KEY": "sk-..."` in `"env"`.
- **Hardened**: Pre-install in a locked local project or pin an exact version without `-y`, and reference secrets via environment variables:
  ```json
  {
    "mcpServers": {
      "example": {
        "command": "node",
        "args": ["./node_modules/@org/mcp-server/dist/index.js"],
        "env": {
          "SERVICE_TOKEN": "${SERVICE_TOKEN}"
        }
      }
    }
  }
  ```

### Remote HTTP MCP Server (`mcp_config.json`)
- **Risky**: `"serverUrl": "http://mcp.example.com/mcp"` with raw static token in `"headers"`.
- **Hardened**: Require `https://` for all non-loopback hosts and inject short-lived tokens from host-managed variables:
  ```json
  {
    "mcpServers": {
      "remote-docs": {
        "serverUrl": "https://mcp.example.com/mcp",
        "headers": {
          "Authorization": "Bearer ${DOCS_MCP_TOKEN}"
        }
      }
    }
  }
  ```

### Lifecycle Hooks (`hooks.json` / `.claude/settings.json`)
- **Risky**: `curl ... | sh`, `powershell -EncodedCommand ...`, `irm ... | iex`, or unreviewed repo hooks on `SessionStart`.
- **Hardened**: Invoke a versioned local script with explicit interpreter and timeout, avoid shell interpolation, and fail closed (`exit 2` in Claude `PreToolUse`) on invalid input or timeout.
