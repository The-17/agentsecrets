# agentsecrets-plugin (Python)

Zero-knowledge credential tool for LangChain, CrewAI, AutoGen, and LlamaIndex.

```bash
pip install agentsecrets-plugin
```

```python
from agentsecrets_plugin import AgentSecretsClient

result = AgentSecretsClient().call(
    {
        "url": "https://api.example.com/v1/things",
        "injections": {"bearer": "EXAMPLE_API_KEY"},
    }
)
```

## Mode settings

Set the mode once in the project. The SDK reads these files in order:

1. `AGENTSECRETS_SETTINGS_FILE`, for a mounted container config
2. `.agentsecrets/settings.json` in the working directory
3. `agentsecrets.json` in the working directory
4. `~/.agentsecrets/config.json`, the file the CLI writes

```json
// .agentsecrets/settings.json
{
  "mode": "cloud",
  "environment": "production",
  "token_file": "/run/secrets/agentsecrets-token"
}
```

`mode` may be `local` or `cloud`. Local mode uses the installed helper binary.
Cloud mode uses a workload token. Constructor arguments and environment
variables override the file. There is no fallback between modes.

## Cloud mode without a local machine

A committed project setting plus a mounted token file is enough:

```json
// .agentsecrets/settings.json
{"mode": "cloud"}
```

Provide a workload token with `AGENTSECRETS_TOKEN` or
`AGENTSECRETS_TOKEN_FILE`. The resolver host is fixed and cannot be moved by an
environment variable.

In a container where no file is writable, set `AGENTSECRETS_MODE=cloud` and the
token. Environment overrides the persisted setting. Conflicting mode variables
fail closed. An ambient token alone does not silently select cloud when the
setting says local.

See the [main README](../README.md) for the tool schema, framework adapters,
and security model.
