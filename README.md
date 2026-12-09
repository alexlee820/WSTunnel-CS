# WSTunnel-CS — .NET Framework 4.8 + Rust v11 Interoperability

A WebSocket-based TCP tunneling tool. This version extends the original C# project with **.NET Framework 4.8**, single-EXE deployment, and interoperability with [`erebe/wstunnel` v11.1.0](https://github.com/erebe/wstunnel/releases/tag/v11.1.0).

> **Original project credit:** The original source code and legacy C# tunneling protocol in this repository came from [hetaoos/WSTunnel](https://github.com/hetaoos/WSTunnel). Please preserve the original attribution. The Rust v11 compatibility mode is an addition made in this modified version; it was not part of the original project.

## Features

- **Dual-protocol client**
  - Preserves the original C# WebSocket/AES-token protocol.
  - Adds `--rust-v11` to connect directly to a Rust `wstunnel` v11.1.0 server.
- **Forward TCP**
  - Exposes a local TCP listener and forwards connections through WebSocket to a specified target.
- **Reverse SOCKS5**
  - Creates a SOCKS5 listener on the machine running the Rust server.
  - The Windows client establishes the actual target connections, allowing the remote machine to use the client's network and DNS resolver.
- **.NET Framework 4.8**
  - All projects target `net48`; the client uses C# 8.
- **Single EXE**
  - Costura.Fody embeds managed dependencies, so deployment only requires `WSClient.exe`.
- **WS and WSS**
  - Supports TLS, path-prefix restrictions, optional certificate verification, and WebSocket masking.
- **Concurrency and recovery**
  - Each connection has independent state.
  - Reverse SOCKS5 supports concurrent sessions, a 30-second idle retry cycle, and a 10-second target-connect timeout.
- **English CLI and startup logging**
  - Console messages, errors, and source comments are in English.
  - Supplied arguments are printed at startup. `--key` is redacted, while `--path-prefix` is displayed as provided.
- **Test project**
  - Covers JWTs, base64url, WebSocket handshakes, response cookies, frames, masking, ping/pong, cancellation, and argument logging.

## Differences from the Original Version

| Area | Original version | Current version |
| --- | --- | --- |
| Client runtime | .NET 6 | .NET Framework 4.8 |
| Core library | .NET Standard 2.1 | .NET Framework 4.8 |
| Server hosting | ASP.NET Core Minimal API | Classic ASP.NET / IIS / System.Web |
| Tunnel protocols | Legacy C# protocol only | Legacy C# protocol + Rust v11.1.0 |
| Forward TCP | Supported | Preserved, including interoperability with Rust servers |
| Reverse SOCKS5 | Not supported | Supported |
| Deployment | Multiple DLLs | Single `WSClient.exe` |
| CLI | Chinese, no startup argument logging | English, startup argument logging |
| Tests | No separate test project | `WSClient.Tests` |
| System.Text.Json | 6.0.5 | 6.0.10 |

The original C# client/server protocol remains available, and existing legacy commands can still be used. Rust mode is a separate code path and does not use the legacy C# AES token or payload encryption.

## How It Works

### Forward TCP

```text
Local application
  → Local TCP listener
  → WSClient --rust-v11
  → Rust WSTunnel Server
  → Specified TCP target
```

For example, local address `127.0.0.1:12345` can connect through the remote server to `127.0.0.1:22` **on the server side**.

### Reverse SOCKS5

```text
Application on remote machine / proxychains4
  → SOCKS5 listener on remote machine
  → Rust WSTunnel Server
  → Local WSClient --rust-v11 --reverse-socks
  → Local network / DNS
  → Internet or internal target
```

As a result, the public IP observed by the remote machine is the **local network's egress IP**, not the remote machine's own IP address.

## Project Layout

| Folder / file | Purpose |
| --- | --- |
| `WSClient/` | Windows console client, CLI, legacy tunnels, and Rust forward/reverse modes |
| `WSClient/RustV11/` | Rust v11 JWT, WebSocket transport, relay, and workers |
| `WSTunnel/` | Legacy C# core library, TCP handling, and legacy token/encryption code |
| `WSTunnel.Example/` | IIS / ASP.NET 4.8 example for the legacy C# server |
| `WSClient.Tests/` | .NET Framework 4.8 test executable |
| `WSClient/FodyWeavers.xml` | Costura single-EXE configuration |
| `WSTunnel.sln` | Complete solution |

When using only Rust mode, deployment requires just `WSClient.exe` and the remote Rust server. `WSTunnel.Example` is not required.

## Requirements

### Client

- Windows
- .NET Framework 4.8
- To build from source: Visual Studio 2022 or a .NET SDK that supports `net48`

### Legacy C# Server (Optional)

- Windows IIS or IIS Express
- Integrated managed pipeline
- WebSocket Protocol enabled

### Rust Server

- A platform supported by the official Rust `wstunnel` v11.1.0 binaries
- Download: [v11.1.0 release](https://github.com/erebe/wstunnel/releases/tag/v11.1.0)

## Build

```powershell
dotnet restore WSTunnel.sln
dotnet build WSTunnel.sln -c Release
```

Run the tests:

```powershell
.\WSClient.Tests\bin\Release\net48\WSClient.Tests.exe
```

Client output:

```text
WSClient\bin\Release\net48\WSClient.exe
```

### Single-EXE Deployment

The project uses **Costura.Fody 6.2.0** to embed System.CommandLine, System.Text.Json, DotNetty, and other managed dependencies.

For deployment, copy only:

```text
WSClient.exe
```

The DLLs and `.exe.config` in the build output are not required alongside the packaged executable. This is managed single-EXE packaging, not a native self-contained binary; .NET Framework 4.8 is still required on the target machine.

## Using It with Rust v11.1.0

### 1. Start the Rust Server

Replace `YOUR_LONG_RANDOM_SECRET` with a random string of at least 32 characters:

```bash
chmod +x ./wstunnel
./wstunnel server \
  --restrict-http-upgrade-path-prefix 'YOUR_LONG_RANDOM_SECRET' \
  wss://0.0.0.0:8443
```

Use a firewall or security group to allow only trusted client IP addresses. Do not expose the service to the entire internet without additional access controls.

### 2. Forward TCP

The following example forwards local port `12345` through the Rust server to `127.0.0.1:22` **on the server side**:

```powershell
WSClient.exe --rust-v11 `
  --server wss://server.example.com:8443 `
  --path-prefix 'YOUR_LONG_RANDOM_SECRET' `
  --tunnel 127.0.0.1:12345:127.0.0.1:22
```

Then connect locally:

```powershell
ssh -p 12345 user@127.0.0.1
```

Repeat `--tunnel` to create multiple forward tunnels:

```powershell
WSClient.exe --rust-v11 `
  --server wss://server.example.com:8443 `
  --path-prefix 'YOUR_LONG_RANDOM_SECRET' `
  --tunnel 127.0.0.1:12345:127.0.0.1:22 `
  --tunnel 127.0.0.1:13306:127.0.0.1:3306
```

### 3. Reverse SOCKS5: Use the Local Network from the Remote Machine

Run this on the local Windows machine:

```powershell
WSClient.exe --rust-v11 `
  --server wss://server.example.com:8443 `
  --path-prefix 'YOUR_LONG_RANDOM_SECRET' `
  --reverse-socks 127.0.0.1:1080
```

Then run this on the machine hosting the Rust server:

```bash
curl -x socks5h://127.0.0.1:1080 https://api.ipify.org
```

The expected result is the **local network's egress IP address**. Using `socks5h` also sends DNS resolution through the tunnel.

### 4. Use proxychains4

On Ubuntu or Debian:

```bash
sudo apt-get update
sudo apt-get install -y proxychains-ng
```

Configure `/etc/proxychains4.conf`; other distributions may use `/etc/proxychains.conf`:

```ini
strict_chain
proxy_dns

[ProxyList]
socks5 127.0.0.1 1080
```

Examples:

```bash
proxychains4 -q curl https://api.ipify.org
proxychains4 -q <command>
```

With `proxy_dns` and the reverse tunnel, DNS requests are handled through the local network side.

## Rust v11 Protocol Interoperability

This implementation targets the public Rust v11.1.0 WebSocket protocol:

- HTTP Upgrade path: `/{prefix}/events`; the default is `/v1/events`
- Tunnel metadata: `Sec-WebSocket-Protocol: v1, authorization.bearer.<JWT>`
- Forward TCP protocol JSON: `{"Tcp":{"proxy_protocol":false}}`
- Reverse SOCKS5 protocol JSON: `{"ReverseSocks5":{"timeout":null,"credentials":null}}`
- Payload: raw binary WebSocket frames without the legacy C# AES payload encryption
- Reverse target: the Rust server returns it to the client as a JWT in the `Cookie` header of the HTTP 101 response
- The Rust server handles the SOCKS5 greeting and CONNECT request; the C# client decodes the target and establishes a TCP connection from the local machine

The implementation is located in `WSClient/RustV11/`.

Current interoperability scope:

- WebSocket `ws://` and `wss://`
- Forward TCP
- Reverse SOCKS5 TCP CONNECT
- Concurrent sessions
- Ping/pong, close, fragmentation, masking, and retry handling

Rust UDP, HTTP/2, WebTransport, HTTP proxy, mTLS, and reverse HTTP proxy modes are not currently implemented.

## Legacy C# Mode

The original usage remains available:

```powershell
WSClient.exe --server ws://localhost:8080/ws `
  --tunnel 127.0.0.1:12345:127.0.0.1:22 `
  --key "azleKxOgDmp4wV7l"
```

The `--key` value must be exactly 16 bytes after UTF-8 encoding and must match the server key.

The IIS example is in `WSTunnel.Example/` and includes:

- `Global.asax` and `Global.asax.cs`
- `Web.config`
- `/ws` handler mapping
- .NET Framework assembly binding redirects

## CLI Summary

```text
-s, --server <server>              WebSocket server; required
-t, --tunnel <tunnel>              [bind_address:]bind_port:target:port
-k, --key <key>                    Legacy C# 16-byte UTF-8 key
--rust-v11                         Use the Rust v11 protocol
-R, --reverse-socks <address>      [remote_bind_ip:]port
--path-prefix <prefix>             Rust path prefix; default: v1
--tls-verify-certificate           Verify the Rust WSS certificate
--websocket-mask-frame             Enable Rust WebSocket masking
--help                             Show full help
```

Legacy C# mode requires at least one `--tunnel`. Rust mode requires `--tunnel` or `--reverse-socks`.

Example startup output:

```text
Arguments: --server wss://server:8443 --rust-v11 --path-prefix demo --reverse-socks 127.0.0.1:1080 --key ***
```

## Security Notes

- Use `wss://`, a trusted certificate, and `--tls-verify-certificate` in production.
- To match the Rust client's default behavior, certificate verification is disabled by default; the client prints a warning.
- Rust v11.1.0 JWTs are tunnel metadata and **should not be treated as a standalone authentication boundary**. Combine path restrictions, TLS/mTLS, and network ACLs.
- Rust-mode local listeners bind to `127.0.0.1` by default. If you explicitly bind to `0.0.0.0`, configure appropriate firewall and source-address restrictions.
- Legacy C# mode retains the original default key, AES-ECB, and `System.Random` design. It should not be considered a repaired security protocol; change the default key or prefer Rust mode.
- `--path-prefix` is intentionally shown in startup argument logs. If you treat it as a secret, protect console and log access accordingly.
- Enable `--websocket-mask-frame` only when the Rust server is configured to use WebSocket masking.

## Testing and Verification

In addition to `WSClient.Tests`, this modified version has been tested against a real Rust v11.1.0 server:

- WS/WSS forward TCP
- 1 MiB payload integrity
- Concurrent forward connections
- Concurrent reverse SOCKS5 connections
- Acceptance of new reverse sessions while a slow target is active
- Ubuntu `proxychains4` through the local network egress
- Single-EXE execution from an isolated directory with no DLLs or config file

## Credits

- **Original C# project and legacy protocol:** [hetaoos/WSTunnel](https://github.com/hetaoos/WSTunnel)
- **Rust interoperability target:** [erebe/wstunnel](https://github.com/erebe/wstunnel), specifically [v11.1.0](https://github.com/erebe/wstunnel/releases/tag/v11.1.0)
- **Dependencies:** DotNetty, System.CommandLine, System.Text.Json, Microsoft.Extensions, and Costura.Fody

This modified version is not an official release of either the original C# project or the Rust project. The original authors and dependency authors retain attribution and rights to their respective contributions.
