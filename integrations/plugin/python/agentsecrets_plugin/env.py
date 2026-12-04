"""Mode resolution and the child-process environment allowlist."""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional

from .environment import parse_environment
from .errors import ConfigurationError

# The single resolver host. There is no environment variable or config knob for
# it: resolution and billing are a fixed official service. The transport takes a
# URL argument only so tests can point at a local server.
DEFAULT_RESOLVER_URL = "https://resolver.agentsecrets.tech"
MODES = ("local", "cloud")
SETTINGS_FILE_ENV = "AGENTSECRETS_SETTINGS_FILE"
PROJECT_SETTINGS_FILES = (
    ".agentsecrets/settings.json",
    "agentsecrets.json",
    ".agentsecrets/project.json",
)

# Variables the helper may legitimately need. The cloud workload token and
# the use-cloud switch are deliberately absent.
CHILD_ENV_KEYS = (
    "PATH",
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "SystemRoot",
    "COMSPEC",
    "PATHEXT",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "AGENTSECRETS_ENV",
    "AGENTSECRETS_PROXY_PORT",
    "AGENTSECRETS_KEYCHAIN_CACHE_TTL_MS",
    "AGENTSECRETS_SERVER_URL",
    "AGENTSECRETS_API_URL",
    "AGENTSECRETS_STORAGE_MODE",
    "AS_AGENT_TOKEN",
    "AS_AGENT_TOKEN_FILE",
    "AGENTSECRETS_AGENT_TOKEN",
    "AGENTSECRETS_AGENT_TOKEN_FILE",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
)

# Even if the caller passes an override, these never reach a child.
NEVER_FORWARD = (
    "AGENTSECRETS_TOKEN",
    "AGENTSECRETS_TOKEN_FILE",
    "AGENTSECRETS_MODE",
    "AGENTSECRETS_USE_CLOUD",
    "AGENTSECRETS_SESSION_TOKEN",
    "AGENTSECRETS_PLUGIN_MODE",
    "AGENTSECRETS_SETTINGS_FILE",
    "AGENTSECRETS_BINARY",
)


@dataclass(frozen=True)
class ModeConfig:
    mode: str
    binary: Optional[str] = None
    token: Optional[str] = None
    resolver_url: str = DEFAULT_RESOLVER_URL
    environment: Optional[str] = None


def find_binary(explicit: Optional[str] = None) -> Optional[str]:
    candidate = (explicit or os.environ.get("AGENTSECRETS_BINARY") or "").strip()
    if candidate:
        path = Path(candidate).expanduser()
        if path.is_file():
            return str(path)
        found = shutil.which(candidate)
        if found:
            return found
        return None
    return shutil.which("agentsecrets")


def read_token(explicit: Optional[str] = None, token_file: Optional[str] = None) -> Optional[str]:
    token = (explicit or os.environ.get("AGENTSECRETS_TOKEN") or "").strip()
    if token:
        return token

    path_value = (token_file or os.environ.get("AGENTSECRETS_TOKEN_FILE") or "").strip()
    if not path_value:
        return None
    path = Path(path_value).expanduser()
    try:
        token = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ConfigurationError(f"cannot read AGENTSECRETS_TOKEN_FILE at {path}") from exc
    if not token:
        raise ConfigurationError(f"AGENTSECRETS_TOKEN_FILE at {path} is empty")
    return token


def settings_path(explicit: Optional[str] = None) -> Path:
    """Path to the settings file.

    A developer sets the project's mode once in the codebase. The SDK checks
    .agentsecrets/settings.json, agentsecrets.json, and the CLI's
    .agentsecrets/project.json in the working directory, then the global
    config. AGENTSECRETS_SETTINGS_FILE supports a mounted container config and
    takes precedence over every discovery path.
    """
    value = (explicit or os.environ.get(SETTINGS_FILE_ENV) or "").strip()
    if value:
        return Path(value).expanduser()
    for relative in PROJECT_SETTINGS_FILES:
        candidate = Path.cwd() / relative
        if candidate.is_file():
            return candidate
    return Path.home() / ".agentsecrets" / "config.json"


def read_settings(path: Optional[str] = None) -> dict:
    """Read the settings object. Missing settings are not an error."""
    target = settings_path(path)
    try:
        raw = target.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ConfigurationError(f"cannot read AgentSecrets settings at {target}") from exc

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigurationError(f"AgentSecrets settings at {target} are not valid JSON") from exc
    if not isinstance(data, dict):
        raise ConfigurationError(f"AgentSecrets settings at {target} must be a JSON object")
    return data


def read_settings_mode(path: Optional[str] = None) -> Optional[str]:
    """Read the persisted mode. Missing settings are not an error."""
    data = read_settings(path)
    value = data.get("default_mode", data.get("mode"))
    if value is None or value == "":
        return None
    mode = str(value).strip().lower()
    if mode not in MODES:
        raise ConfigurationError(
            f"AgentSecrets settings mode must be one of {', '.join(MODES)}; got {mode!r}"
        )
    return mode


def _env_mode() -> Optional[str]:
    """Resolve the container overrides. Conflicting values fail closed."""
    candidates = []

    for name in ("AGENTSECRETS_MODE", "AGENTSECRETS_PLUGIN_MODE"):
        value = (os.environ.get(name) or "").strip().lower()
        if value:
            candidates.append((name, value))

    use_cloud = (os.environ.get("AGENTSECRETS_USE_CLOUD") or "").strip().lower()
    if use_cloud in ("1", "true", "yes", "on"):
        candidates.append(("AGENTSECRETS_USE_CLOUD", "cloud"))
    elif use_cloud in ("0", "false", "no", "off"):
        candidates.append(("AGENTSECRETS_USE_CLOUD", "local"))
    elif use_cloud:
        raise ConfigurationError(
            f"AGENTSECRETS_USE_CLOUD must be a boolean; got {use_cloud!r}"
        )

    for name, value in candidates:
        if value not in MODES:
            raise ConfigurationError(
                f"{name} must be one of {', '.join(MODES)}; got {value!r}"
            )

    distinct = {value for _, value in candidates}
    if len(distinct) > 1:
        names = ", ".join(name for name, _ in candidates)
        raise ConfigurationError(f"conflicting AgentSecrets mode settings: {names}")
    return next(iter(distinct), None)


def resolve_mode(
    *,
    mode: Optional[str] = None,
    binary: Optional[str] = None,
    token: Optional[str] = None,
    token_file: Optional[str] = None,
    resolver_url: Optional[str] = None,
    settings_file: Optional[str] = None,
    environment: Optional[str] = None,
) -> ModeConfig:
    settings = read_settings(settings_file)

    requested = (mode or "").strip().lower()
    if requested and requested not in MODES:
        raise ConfigurationError(
            f"mode must be one of {', '.join(MODES)}; got {requested!r}"
        )
    if not requested:
        requested = _env_mode() or read_settings_mode(settings_file) or ""

    binary_value = binary or settings.get("binary")
    token_file_value = token_file or settings.get("token_file")
    environment_value = environment or settings.get("environment")

    found_binary = find_binary(binary_value)
    found_token = read_token(token, token_file_value)
    url = (resolver_url or DEFAULT_RESOLVER_URL).strip()
    resolved_env = parse_environment(str(environment_value)) if environment_value else None

    if requested == "local":
        if not found_binary:
            raise ConfigurationError(
                "local mode was requested but no agentsecrets binary was found. "
                "Install the CLI or set AGENTSECRETS_BINARY."
            )
        return ModeConfig("local", binary=found_binary, resolver_url=url, environment=resolved_env)

    if requested == "cloud":
        if not found_token:
            raise ConfigurationError(
                "cloud mode was requested but no workload token was found. "
                "Set AGENTSECRETS_TOKEN or AGENTSECRETS_TOKEN_FILE."
            )
        return ModeConfig("cloud", token=found_token, resolver_url=url, environment=resolved_env)

    if found_binary:
        return ModeConfig("local", binary=found_binary, resolver_url=url, environment=resolved_env)
    if found_token:
        return ModeConfig("cloud", token=found_token, resolver_url=url, environment=resolved_env)

    raise ConfigurationError(
        "no AgentSecrets mode is available. Install the agentsecrets CLI for local mode, "
        "or set AGENTSECRETS_TOKEN or AGENTSECRETS_TOKEN_FILE for cloud mode."
    )


def build_child_env(overrides: Optional[Mapping[str, str]] = None) -> dict[str, str]:
    """Build the helper's environment from an allowlist.

    The parent environment is never forwarded wholesale. In particular the
    cloud workload token, the use-cloud switch, and the plugin's own mode
    variables are scrubbed even when a caller supplies an override.
    """

    env = {key: os.environ[key] for key in CHILD_ENV_KEYS if key in os.environ}
    if overrides:
        for key, value in overrides.items():
            if key in NEVER_FORWARD:
                continue
            env[str(key)] = str(value)
    for key in NEVER_FORWARD:
        env.pop(key, None)
    return env
