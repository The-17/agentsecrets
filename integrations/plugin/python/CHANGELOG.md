# Changelog

## 0.1.1

### Security

- Error and redirect response bodies are read through the existing capped
  reader at 64 KiB instead of being buffered without a limit. A hostile
  resolver can no longer exhaust client memory on the failure path.
- `LocalHelperTransport` now receives the resolved token, so exact-token
  redaction actually fires on helper stderr instead of relying only on the
  `agt_` prefix pattern.

## 0.1.0

- Initial release.
