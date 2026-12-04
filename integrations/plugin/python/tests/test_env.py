from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agentsecrets_plugin.env import (
    DEFAULT_RESOLVER_URL,
    NEVER_FORWARD,
    build_child_env,
    find_binary,
    read_settings,
    read_settings_mode,
    read_token,
    resolve_mode,
    settings_path,
)
from agentsecrets_plugin.errors import ConfigurationError


class SettingsTests(unittest.TestCase):
    def _write(self, path: Path, data: dict) -> None:
        path.write_text(json.dumps(data), encoding="utf-8")

    def test_persisted_cloud_setting_selects_cloud(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "agentsecrets_plugin.env.shutil.which", return_value=None
        ):
            settings = Path(tmp) / "config.json"
            self._write(settings, {"default_mode": "cloud"})
            config = resolve_mode(token="workload-token", settings_file=str(settings))
        self.assertEqual(config.mode, "cloud")

    def test_persisted_local_setting_beats_ambient_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=True):
            settings = Path(tmp) / "config.json"
            self._write(settings, {"mode": "local"})
            binary = Path(tmp) / "agentsecrets"
            binary.write_text("", encoding="utf-8")
            config = resolve_mode(
                binary=str(binary), token="workload-token", settings_file=str(settings)
            )
        self.assertEqual(config.mode, "local")

    def test_environment_overrides_persisted_setting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {"AGENTSECRETS_MODE": "cloud"}, clear=True
        ), mock.patch("agentsecrets_plugin.env.shutil.which", return_value=None):
            settings = Path(tmp) / "config.json"
            self._write(settings, {"default_mode": "local"})
            config = resolve_mode(token="workload-token", settings_file=str(settings))
        self.assertEqual(config.mode, "cloud")

    def test_conflicting_environment_modes_fail_closed(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"AGENTSECRETS_MODE": "cloud", "AGENTSECRETS_PLUGIN_MODE": "local"},
            clear=True,
        ):
            with self.assertRaises(ConfigurationError):
                resolve_mode(token="workload-token")

    def test_settings_file_from_environment_is_used(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ,
            {"AGENTSECRETS_SETTINGS_FILE": str(Path(tmp) / "config.json")},
            clear=True,
        ), mock.patch("agentsecrets_plugin.env.shutil.which", return_value=None):
            self._write(Path(tmp) / "config.json", {"default_mode": "cloud"})
            config = resolve_mode(token="workload-token")
            self.assertEqual(settings_path(), Path(tmp) / "config.json")
        self.assertEqual(config.mode, "cloud")

    def test_invalid_or_malformed_settings_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=True):
            settings = Path(tmp) / "config.json"
            settings.write_text("not json", encoding="utf-8")
            with self.assertRaises(ConfigurationError):
                read_settings_mode(str(settings))
            self._write(settings, {"default_mode": "sideways"})
            with self.assertRaises(ConfigurationError):
                read_settings_mode(str(settings))

    def test_project_settings_are_discovered_before_global(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "agentsecrets_plugin.env.Path.cwd", return_value=Path(tmp)
        ), mock.patch("agentsecrets_plugin.env.Path.home", return_value=Path("/no/home")), mock.patch(
            "agentsecrets_plugin.env.shutil.which", return_value=None
        ):
            project = Path(tmp) / ".agentsecrets" / "settings.json"
            project.parent.mkdir(parents=True)
            self._write(project, {"mode": "cloud"})
            config = resolve_mode(token="workload-token")
            self.assertEqual(settings_path(), project)
        self.assertEqual(config.mode, "cloud")

    def test_agentsecrets_json_is_also_discovered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "agentsecrets_plugin.env.Path.cwd", return_value=Path(tmp)
        ), mock.patch("agentsecrets_plugin.env.shutil.which", return_value=None):
            project = Path(tmp) / "agentsecrets.json"
            self._write(project, {"mode": "cloud"})
            config = resolve_mode(token="workload-token")
        self.assertEqual(config.mode, "cloud")

    def test_cli_project_json_is_discovered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "agentsecrets_plugin.env.Path.cwd", return_value=Path(tmp)
        ), mock.patch("agentsecrets_plugin.env.shutil.which", return_value=None):
            token_file = Path(tmp) / "token"
            token_file.write_text("file-token\n", encoding="utf-8")
            project = Path(tmp) / ".agentsecrets" / "project.json"
            project.parent.mkdir(parents=True)
            self._write(
                project,
                {
                    "project_id": "proj-1",
                    "mode": "cloud",
                    "environment": "production",
                    "token_file": str(token_file),
                },
            )
            config = resolve_mode()
        self.assertEqual(config.mode, "cloud")
        self.assertEqual(config.environment, "production")
        self.assertEqual(config.token, "file-token")

    def test_project_local_setting_uses_binary_and_ignores_ambient_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "agentsecrets_plugin.env.Path.cwd", return_value=Path(tmp)
        ):
            project = Path(tmp) / "agentsecrets.json"
            binary = Path(tmp) / "agentsecrets"
            binary.write_text("", encoding="utf-8")
            self._write(project, {"mode": "local", "binary": str(binary)})
            config = resolve_mode(token="workload-token")
        self.assertEqual(config.mode, "local")
        self.assertEqual(config.binary, str(binary))

    def test_project_settings_apply_environment_and_token_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "agentsecrets_plugin.env.Path.cwd", return_value=Path(tmp)
        ), mock.patch("agentsecrets_plugin.env.shutil.which", return_value=None):
            token_file = Path(tmp) / "token"
            token_file.write_text("file-token\n", encoding="utf-8")
            project = Path(tmp) / "agentsecrets.json"
            self._write(
                project,
                {"mode": "cloud", "environment": "production", "token_file": str(token_file)},
            )
            data = read_settings()
            config = resolve_mode()
        self.assertEqual(data["environment"], "production")
        self.assertEqual(config.mode, "cloud")
        self.assertEqual(config.token, "file-token")
        self.assertEqual(config.environment, "production")

    def test_explicit_arguments_override_project_settings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "agentsecrets_plugin.env.Path.cwd", return_value=Path(tmp)
        ), mock.patch("agentsecrets_plugin.env.shutil.which", return_value=None):
            binary = Path(tmp) / "agentsecrets"
            binary.write_text("", encoding="utf-8")
            project = Path(tmp) / "agentsecrets.json"
            self._write(project, {"mode": "cloud", "environment": "production"})
            config = resolve_mode(mode="local", binary=str(binary), environment="development")
        self.assertEqual(config.mode, "local")
        self.assertEqual(config.environment, "development")


class ChildEnvTests(unittest.TestCase):
    def test_allowlist_keeps_config_and_scrubs_cloud_token(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "PATH": "/usr/bin",
                "AGENTSECRETS_ENV": "staging",
                "AGENTSECRETS_PROXY_PORT": "8787",
                "AS_AGENT_TOKEN": "agent-token",
                "AGENTSECRETS_TOKEN": "workload-token",
                "AGENTSECRETS_TOKEN_FILE": "/tmp/token",
                "AGENTSECRETS_USE_CLOUD": "1",
                "AGENTSECRETS_MODE": "cloud",
                "AGENTSECRETS_PLUGIN_MODE": "cloud",
                "AGENTSECRETS_SETTINGS_FILE": "/tmp/settings.json",
                "AGENTSECRETS_BINARY": "/bin/agentsecrets",
                "UNRELATED_SECRET": "nope",
            },
            clear=True,
        ):
            env = build_child_env()
        self.assertEqual(env["PATH"], "/usr/bin")
        self.assertEqual(env["AGENTSECRETS_ENV"], "staging")
        self.assertEqual(env["AS_AGENT_TOKEN"], "agent-token")
        self.assertNotIn("UNRELATED_SECRET", env)
        for key in NEVER_FORWARD:
            self.assertNotIn(key, env)

    def test_overrides_cannot_reintroduce_never_forward_keys(self) -> None:
        env = build_child_env(
            {
                "AGENTSECRETS_TOKEN": "workload-token",
                "AGENTSECRETS_USE_CLOUD": "1",
                "CUSTOM": "value",
            }
        )
        self.assertNotIn("AGENTSECRETS_TOKEN", env)
        self.assertNotIn("AGENTSECRETS_USE_CLOUD", env)
        self.assertEqual(env["CUSTOM"], "value")


class ModeTests(unittest.TestCase):
    def test_resolver_url_is_fixed_and_env_override_is_ignored(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"AGENTSECRETS_CLOUD_RESOLVER_URL": "https://resolver.example"},
            clear=True,
        ), mock.patch("agentsecrets_plugin.env.shutil.which", return_value=None):
            config = resolve_mode(token="workload-token")
        self.assertEqual(config.resolver_url, DEFAULT_RESOLVER_URL)

    def test_explicit_local_without_binary_fails(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "agentsecrets_plugin.env.shutil.which", return_value=None
        ):
            with self.assertRaises(ConfigurationError):
                resolve_mode(mode="local")

    def test_explicit_cloud_without_token_fails(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "agentsecrets_plugin.env.shutil.which", return_value=None
        ):
            with self.assertRaises(ConfigurationError):
                resolve_mode(mode="cloud")

    def test_invalid_mode_fails(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "agentsecrets_plugin.env.shutil.which", return_value=None
        ):
            with self.assertRaises(ConfigurationError):
                resolve_mode(mode="sideways")

    def test_explicit_binary_resolves_local(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=True):
            binary = Path(tmp) / "agentsecrets"
            binary.write_text("", encoding="utf-8")
            config = resolve_mode(binary=str(binary))
        self.assertEqual(config.mode, "local")
        self.assertEqual(config.binary, str(binary))

    def test_token_resolves_cloud_when_no_binary(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "agentsecrets_plugin.env.shutil.which", return_value=None
        ):
            config = resolve_mode(token="workload-token")
        self.assertEqual(config.mode, "cloud")
        self.assertEqual(config.token, "workload-token")

    def test_auto_prefers_local_over_cloud(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=True):
            binary = Path(tmp) / "agentsecrets"
            binary.write_text("", encoding="utf-8")
            config = resolve_mode(binary=str(binary), token="workload-token")
        self.assertEqual(config.mode, "local")

    def test_token_file_is_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=True):
            token_file = Path(tmp) / "token"
            token_file.write_text("file-token\n", encoding="utf-8")
            self.assertEqual(read_token(token_file=str(token_file)), "file-token")
            config = resolve_mode(token_file=str(token_file))
        self.assertEqual(config.mode, "cloud")
        self.assertEqual(config.token, "file-token")

    def test_missing_token_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ConfigurationError):
                read_token(token_file=str(Path(tmp) / "missing"))

    def test_find_binary_returns_none_for_missing_explicit_path(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(find_binary("/no/such/agentsecrets"))


if __name__ == "__main__":
    unittest.main()
