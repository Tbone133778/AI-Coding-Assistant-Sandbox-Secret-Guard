"""A constrained command runner for a designated workspace."""

import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Sequence

from secret_guard.redactor import redact_text

_SENSITIVE_ENVIRONMENT_VARIABLES = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GITHUB_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
)
_SHELL_COMMANDS = {
    "bash",
    "csh",
    "dash",
    "fish",
    "ksh",
    "sh",
    "tcsh",
    "zsh",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
}
_PATH_LITERAL_PATTERN = re.compile(
    r"""(?:^|[\s=:'"])((?:/|(?:\.\./)+)[^\s'";,)]*|(?:[A-Za-z0-9._~+-]+/)*\.\.(?:/[^\s'";,)]*)?)"""
)


def resolve_workspace(workspace: str | Path) -> Path:
    """Validate and resolve the workspace directory."""
    resolved = Path(workspace).expanduser().resolve(strict=True)
    if not resolved.is_dir():
        raise NotADirectoryError(f"workspace is not a directory: {resolved}")
    return resolved


def _ensure_path_is_within_workspace(path_text: str, workspace: Path) -> None:
    candidate = Path(path_text).expanduser()
    if not candidate.is_absolute():
        candidate = workspace / candidate
    resolved_candidate = candidate.resolve(strict=False)
    if not resolved_candidate.is_relative_to(workspace):
        raise ValueError(f"command path is outside the workspace: {path_text}")


def validate_command(command: Sequence[str], workspace: str | Path) -> None:
    """Reject dangerous commands and explicit paths that escape the workspace."""
    if not command or not command[0]:
        raise ValueError("a command is required")

    resolved_workspace = resolve_workspace(workspace)
    arguments = [str(argument) for argument in command]
    command_name = Path(arguments[0]).name.lower()

    if command_name in _SHELL_COMMANDS:
        raise ValueError("shell interpreters are not allowed in the sandbox")
    if any(Path(argument).name.lower() == "sudo" for argument in arguments):
        raise ValueError("sudo is not allowed in the sandbox")
    if command_name == "mkfs" or command_name.startswith("mkfs."):
        raise ValueError("filesystem formatting commands are not allowed")
    if command_name == "dd" and any(
        argument.lower().startswith("if=") for argument in arguments[1:]
    ):
        raise ValueError("dd with an input file is not allowed")

    if command_name == "rm":
        options = [
            argument.lower()
            for argument in arguments[1:]
            if argument.startswith("-")
        ]
        recursive = any(
            option == "--recursive"
            or (not option.startswith("--") and "r" in option[1:])
            for option in options
        )
        root_target = any(argument in {"/", "/*"} for argument in arguments[1:])
        if recursive and root_target:
            raise ValueError("recursive deletion of the filesystem root is not allowed")

    for argument in arguments[1:]:
        if argument.startswith("-"):
            path_values = [
                match.group(1)
                for match in _PATH_LITERAL_PATTERN.finditer(argument)
            ]
        else:
            path_values = [argument]
            path_values.extend(
                match.group(1)
                for match in _PATH_LITERAL_PATTERN.finditer(argument)
            )

        for path_value in path_values:
            candidate = Path(path_value)
            if candidate.is_absolute() or ".." in candidate.parts:
                _ensure_path_is_within_workspace(path_value, resolved_workspace)


def run_command(workspace: str | Path, command: Sequence[str]) -> int:
    """Run a command without a shell, redact its output, and return its exit code."""
    resolved_workspace = resolve_workspace(workspace)
    validate_command(command, resolved_workspace)

    environment = os.environ.copy()
    for variable in _SENSITIVE_ENVIRONMENT_VARIABLES:
        environment.pop(variable, None)

    result = subprocess.run(
        list(command),
        cwd=resolved_workspace,
        env=environment,
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    sys.stdout.write(redact_text(result.stdout))
    sys.stderr.write(redact_text(result.stderr))
    return result.returncode