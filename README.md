# happ-decoder

Minimal Python tools to fetch a Happ-style proxy subscription (with mobile client headers), decode it, and turn the result into share links (`vless://`, `hysteria2://`, …) for clients like v2rayN.

## Features

- CLI converter: subscription URL -> list of share links
- Local HTTP service that exposes a v2rayN-compatible Base64 subscription on `http://127.0.0.1:8787/sub`
- JSON (Xray / sing-box outbound) -> URI conversion for common protocols
- Gzip + Base64 handling, short in-memory cache in the service

## Not supported

Encrypted Happ formats are **not** supported:

- `happ://crypt`, `crypt2`, `crypt3`, `crypt4`, `crypt5` links
- AES / `Encrypt-Tag` encrypted subscription bodies
- Provider profile encryption that relies on Happ built-in keys

Plain `https://…` and `happ://add/https://…` subscriptions only.

## Requirements

- Python 3.10+
- Standard library only (no pip packages)

## Usage

### CLI

```bash
python convert.py "https://example.com/your-subscription"
```

Also accepts `happ://add/https://…` (the prefix is stripped).

### Local subscription service (for v2rayN)

```bash
python service.py --url "https://example.com/your-subscription"
```

Or with a config file:

```bash
cp service_config.example.json service_config.json
# edit subscription_url
python service.py --config service_config.json
```

Then in v2rayN:

1. Subscription settings -> Add
2. URL: `http://127.0.0.1:8787/sub`
3. Update subscription

Keep the service running while updating.

### Options

```text
python service.py --help
```

| Flag | Default | Description |
|------|---------|-------------|
| `--url` | — | Happ subscription URL |
| `--config` | — | JSON config path |
| `--host` | `127.0.0.1` | Bind address |
| `--port` | `8787` | Bind port |
| `--cache-ttl` | `3600` | Response cache TTL (seconds) |

---

*This is vibe code — written quickly with an AI assistant, lightly cleaned for publishing. Expect sharp edges.*
