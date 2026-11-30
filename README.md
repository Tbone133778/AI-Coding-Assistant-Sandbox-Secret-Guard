# AI Coding Assistant Sandbox & Secret Guard

A lightweight security wrapper and secret-scanning guardrail designed for AI coding assistants and CLI agents. It confines file and shell operations to an approved project workspace while detecting and redacting API keys, tokens, and sensitive credentials before they are written to disk, logged, or committed to Git.

## Why This Exists
AI coding tools can read files, execute shell commands, and generate patches in seconds—which also creates real risks:
- **Accidental secret leaks:** API keys, `.env` values, or private keys getting copied into source files, logs, or commits.
- **Unintended file access:** Agents modifying files outside the target repository or reading sensitive home-directory configs (`~/.ssh`, `~/.aws`).
- **Destructive commands:** Risky shell operations running without review.

## Key Features
- **Workspace Scoping:** Restricts execution to an explicit target directory and strips sensitive environment variables by default.
- **Command Guardrails:** Blocks high-risk shell patterns before execution.
- **Secret Detection (Regex + Entropy):** Scans code, diffs, and terminal output for known token signatures, private keys, database URIs, and high-entropy strings.
- **Automatic Redaction:** Masks detected secrets in outputs and logs (`[REDACTED:<TYPE>]`) without breaking surrounding context.
- **Pre-Commit Protection:** Scans staged `git diff` changes so secrets never enter your commit history.

## Usage

```fish
# Scan a file or directory for secrets
python3 guard.py scan examples/sample.env

# Print a redacted version without modifying the original file
python3 guard.py redact examples/sample.env

# Run a command inside a workspace
python3 guard.py run --workspace examples -- python3 demo_script.py
```

## Running Tests

```fish
python3 -m unittest discover -s tests -v
```

## Usage

```fish
# Scan a file or directory for secrets
python3 guard.py scan examples/sample.env

# Print a redacted version without modifying the original file
python3 guard.py redact examples/sample.env

# Run a command inside a workspace
python3 guard.py run --workspace examples -- python3 demo_script.py
```

## Running Tests

```fish
python3 -m unittest discover -s tests -v
```
