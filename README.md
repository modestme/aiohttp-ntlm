# aiohttp-ntlm

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

NTLM authentication middleware for [aiohttp](https://github.com/aio-libs/aiohttp) (client middleware support since aiohttp v3.12.0).

## Features

- Transparent NTLM 3-leg handshake (Negotiate / Challenge / Authenticate)
- Server authentication (HTTP 401) and proxy authentication (HTTP 407)
- Channel Binding Tokens (CBT / Extended Protection for Authentication) with RFC 5929 compliance
- Automatic NTLM preference over Negotiate when both are offered
- Session cookie forwarding during the handshake

## Installation

```bash
pip install aiohttp-ntlm
```

## Usage

### Basic Authentication

```python
import asyncio
import aiohttp
from aiohttp_ntlm import HttpNtlmAuthMiddleware

async def main() -> None:
    middleware = HttpNtlmAuthMiddleware("DOMAIN\\username", "password")

    async with aiohttp.ClientSession() as session:
        async with session.get(
            "https://intranet.example.com/api/data",
            middlewares=[middleware],
        ) as response:
            print(response.status, await response.text())

asyncio.run(main())
```

### Disabling Channel Binding Tokens

CBT is enabled by default. Disable it if the server doesn't support Extended Protection or you're connecting over plain HTTP:

```python
middleware = HttpNtlmAuthMiddleware(
    "DOMAIN\\username",
    "password",
    send_cbt=False,
)
```

### Proxy Authentication

The middleware automatically handles HTTP 407 responses using `Proxy-Authenticate` / `Proxy-Authorization` headers with the same NTLM handshake.

## Configuration

| Parameter  | Type   | Default | Description                                                        |
|------------|--------|---------|--------------------------------------------------------------------|
| `username` | `str`  | —       | NTLM username, typically `DOMAIN\user` or `user@domain`            |
| `password` | `str`  | —       | NTLM password                                                      |
| `send_cbt` | `bool` | `True`  | Attach Channel Binding Tokens to the handshake (mitigates relay attacks) |

## How It Works

NTLM authenticates the TCP connection, not individual HTTP requests. The middleware:

1. Sends the original request and inspects the response
2. On 401/407 with NTLM or Negotiate, starts the handshake:
   - **Leg 1** — sends a Type 1 (Negotiate) NTLM token
   - **Leg 2** — extracts the Type 2 (Challenge) token from the server
   - **Leg 3** — sends a Type 3 (Authenticate) token
3. Returns the final authenticated response

All three legs reuse the same TCP connection via `Connection: keep-alive`.

When connecting over TLS with `send_cbt=True`, the middleware extracts the server's TLS certificate and computes a hash per [RFC 5929](https://tools.ietf.org/html/rfc5929) to create a Channel Binding Token, preventing NTLM relay attacks.

## Development

```bash
# Install dependencies
poetry install

# Run tests (unit tests work without a server)
poetry run pytest

# Lint and type check
poetry run ruff check .
poetry run mypy src/
```

### Running Integration Tests

Set environment variables to test against a real NTLM-protected server:

```bash
export NTLM_REQUEST_URL="https://intranet.example.com/api"
export NTLM_USERNAME="DOMAIN\\username"
export NTLM_PASSWORD="password"
poetry run pytest
```

## Implementation Notes

This middleware is inspired by [requests_ntlm](https://github.com/requests/requests-ntlm) and adapted for aiohttp's async middleware API. It uses [pyspnego](https://github.com/jborean93/pyspnego) for NTLM token generation.
