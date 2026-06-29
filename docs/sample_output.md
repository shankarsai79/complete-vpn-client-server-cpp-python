# Sample Output

## Server

```text
[SERVER] Listening on port 9443
[SERVER] AUTH_SUCCESS user=shankar vip=10.8.0.10
[SERVER] ALLOW user=shankar vip=10.8.0.10 dst=internal.app.local:443
[SERVER] HEARTBEAT user=shankar
[SERVER] DISCONNECT user=shankar
```

## Client

```text
[CLIENT] Authenticated. Virtual IP: 10.8.0.10
[CLIENT] Session key received
[CLIENT] Sent tunnel payload to internal.app.local:443
[CLIENT] Server response: ALLOW | allow_internal_https_app | Allow HTTPS access to internal application
[CLIENT] Heartbeat acknowledged
[CLIENT] Disconnected
```

## Python Analyzer

```json
{
  "total_events": 4,
  "auth_success": 1,
  "auth_failed": 0,
  "allowed": 1,
  "denied": 0,
  "unique_users": ["shankar"]
}
```
