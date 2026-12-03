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

## Cloud mode without a local machine

Set the mode once. The SDK reads the same setting the CLI writes:

```json
// ~/.agentsecrets/config.json
{"default_mode": "cloud"}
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
