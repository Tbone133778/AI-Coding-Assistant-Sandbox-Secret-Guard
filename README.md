# AI Coding Assistant Sandbox & Secret Guard

**Stop AI coding agents (Claude Code, Cursor, Codex, Gemini CLI) from leaking your API keys or running destructive commands.**

`secret-guard` is a zero-dependency Python guardrail that confines AI terminal commands to your project workspace and automatically detects or redacts `.env` secrets, private keys, and high-entropy tokens before they hit disk or Git.

---

## Why Developers Use This
AI coding assistants move fast—which makes accidental leaks easy:
- **Accidental Secret Leaks:** `.env` keys or tokens copied into source files, logs, or `git commit`.
- **Out-of-Bounds File Access:** Agents reading `~/.ssh`, `~/.aws`, or editing files outside your repo.
- **Risky Shell Commands:** Unreviewed `rm -rf`, `curl | bash`, or credential-dumping commands.

---

## Quick Start (60 Seconds)

```bash
# Clone & install locally
git clone https://github.com/Tbone133778/AI-Coding-Assistant-Sandbox-Secret-Guard.git
cd AI-Coding-Assistant-Sandbox-Secret-Guard
pip install -e .

# 1. Scan a file or directory for secrets
secret-guard scan examples/sample.env

# 2. Redact detected secrets safely in output
secret-guard redact examples/sample.env

# 3. Run an AI tool or script inside a confined workspace
secret-guard run --workspace ./my-project -- claude
```

---

## Core Features (Free & Open Source)
- **Workspace Sandbox:** Restricts execution to your target project folder and strips sensitive host environment variables (`AWS_*`, `OPENAI_*`, `GITHUB_TOKEN`, etc.).
- **Command Guardrails:** Blocks dangerous shell patterns before execution.
- **Regex + Entropy Scanner:** Catches OpenAI/Anthropic/AWS keys, database URIs, private keys, and high-entropy secrets.
- **Live Output Redaction:** Masks secrets (`[REDACTED:<TYPE>]`) in terminal logs without breaking context.
- **Interactive Web Demo:** Open `web/index.html` locally to test secret detection and redaction in your browser.

---

## Pro Rule & Agent Config Pack (For Teams & Indie Founders)
Want drop-in protection for your entire stack? The **Pro Pack** includes:
- **60+ Extended Secret Signatures** (Stripe, Supabase, Firebase, Vercel, Clerk, Resend, HuggingFace)
- **Ready-to-Use Sandbox Policies** for Claude Code, Cursor, and Linux Fish/Bash shells
- **Automated Pre-Commit Git Hook Installer** to block leaked keys before every `git push`

*(Link coming soon — star this repo to get notified on v0.2!)*

---

## Running Tests
```bash
python3 -m unittest discover -s tests -v
```
