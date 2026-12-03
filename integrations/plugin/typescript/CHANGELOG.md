# Changelog

## 0.1.1

### Security

- Dotted body injection paths now reject `__proto__`, `constructor` and
  `prototype` segments, and intermediate objects are built with a null
  prototype. A model-supplied injection spec can no longer write to
  `Object.prototype` in a long-lived host.
- A local environment assertion no longer accepts a value from the 60-second
  cache when that value differs from the requested environment. Status is
  re-queried and a mismatch fails closed before the proxy call.

## 0.1.0

- Initial release.
