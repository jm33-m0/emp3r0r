# Security Policy

## Supported Versions

Latest release.

## Threat Model

- **Single-operator**: the operator owns the server, workspace, and agents; operator-side attacks are out of scope.
- **Multi-operator**: the server is the trust root. Operators are untrusted relative to the server and each other, and an agent must not let one operator affect another.
- **Hostile agents and target output**: target data may carry credentials or prompt injection and must not take over the C2, another agent, or an operator.
- **Operator-privileged AI tooling**: `emp3r0r mcp` and `detect_loop` run with operator privileges. `mcp.json` constrains tool calls, not the host; prompts and tool results leave the host when using a remote model provider.

## What to Report

**In scope:**
- Agent- or target-initiated C2 takeover, cross-operator impact, or control of another agent (including via prompt-injected model tool calls).
- Authentication, TOFU, session re-keying, WireGuard identity, operator-isolation, target-lock, or job-ownership bypass.
- Server-side privilege escalation or RCE reachable from agent or target input.
- Bypasses that let agent-controlled input stage operator credentials or read/write protected host files.

**Out of scope:**
- Attacks initiated from the operator host, operator credentials, or the AI harness, including local code execution the operator already has.
- Sandboxing the AI harness or `detect_loop` from the operator host.
- Attacks requiring an already-compromised C2 host, self-DoS, missing hardening without an exploit, or unverified AI-generated audit/scanner output.

## AI Security

> [!CAUTION]
> AI features are not a containment boundary.

- Agent-initiated C2 takeover via prompt injection is in scope when untrusted agent/target data causes a practical action against the C2, another agent, or an operator.
- Operator-initiated source edits and builds (`build.sh`, `Makefile`, `config.json`) execute commands with operator privileges by design; edit reviews and prompt rules are soft guardrails, not defenses.
- Run autonomous AI workflows (`detect_loop`, MCP) only inside a dedicated, disposable VM or container.

## Reporting a Vulnerability

AI-assisted research is acceptable, but reports must be understood, written, and reproduced by the reporter.

- Encrypted email: https://jm33.me/pages/gpg.html
- GitHub advisory: https://github.com/jm33-m0/emp3r0r/security/advisories/new
