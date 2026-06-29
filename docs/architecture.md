# Architecture

## High-Level Flow

```text
C++ VPN Client
   |
   | AUTH username token
   v
C++ VPN Server
   |
   | validate token
   | create session
   | assign virtual IP
   v
AUTH_OK virtual_ip session_key

C++ VPN Client
   |
   | encrypted tunnel frame
   v
C++ VPN Server
   |
   | decode frame
   | check access policy
   | write audit log
   v
TUNNEL_RESPONSE ALLOW/DENY
```

## Components

### C++ VPN Server

- Listens for TCP client connections
- Authenticates users using `users.txt`
- Assigns virtual IP addresses from `10.8.0.x`
- Maintains in-memory sessions
- Applies access policy rules
- Writes JSONL audit logs

### C++ VPN Client

- Connects to server
- Sends authentication frame
- Receives assigned virtual IP and session key
- Sends tunnel-style encrypted frame
- Sends heartbeat
- Disconnects cleanly

### Python Tools

- Parse C++ server audit logs
- Generate JSON security report
- Validate user and access policy config files
- Run tests for automation logic

## Protocol Design

The C++ implementation uses length-prefixed frames:

```text
8-byte ASCII length header + payload
```

Example:

```text
00000032AUTH|shankar|demo-token-123
```

## Educational Encryption

The C++ implementation uses a simple XOR-based educational encoding for tunnel payloads. This is not production-grade cryptography. It exists only to demonstrate how tunnel payloads can be encoded and decoded between client and server.

For production systems, use battle-tested cryptographic libraries such as OpenSSL, libsodium, or platform-approved TLS stacks.
