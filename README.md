# Complete VPN Client-Server Lab — C++ and Python

A complete educational VPN-style client-server project using both **C++ and Python**.

This project demonstrates VPN gateway concepts from client to server side: authentication, encrypted tunnel-style frames, virtual IP assignment, session management, heartbeat handling, access policy enforcement, and structured audit logging.

> This is a safe educational VPN lab. It does not modify system routes, does not capture real network traffic, and does not bypass network restrictions. It simulates VPN tunnel behavior using encrypted application-layer frames over TCP.

## Why C++ and Python?

This project is intentionally split into two parts:

### C++ Core VPN Client-Server

The C++ part demonstrates backend/system-level engineering:

- TCP socket programming
- VPN-style client and server
- Length-prefixed protocol frames
- Authentication
- Session management
- Virtual IP allocation
- Access policy checks
- XOR-based educational tunnel encoding
- Server-side audit logging

### Python Automation and Testing Tools

The Python part demonstrates engineering automation:

- Log parsing
- VPN audit report generation
- Config validation
- Security event summarization
- Unit testing
- CLI-based operational tooling

This aligns with profiles involving **C++ backend systems, Linux, socket programming, SSL-VPN concepts, network security, Python automation, and production troubleshooting**.

## Project Structure

```text
complete-vpn-client-server-cpp-python/
├── cpp_client_server/
│   ├── include/
│   │   └── vpn_common.hpp
│   ├── src/
│   │   ├── vpn_client.cpp
│   │   └── vpn_server.cpp
│   ├── config/
│   │   ├── users.txt
│   │   └── access_policy.txt
│   └── Makefile
├── python_tools/
│   ├── mini_vpn/
│   │   ├── __init__.py
│   │   ├── audit_analyzer.py
│   │   └── config_validator.py
│   ├── examples/
│   │   └── sample_audit.log
│   ├── tests/
│   │   ├── test_audit_analyzer.py
│   │   └── test_config_validator.py
│   ├── requirements.txt
│   └── pyproject.toml
├── docs/
│   ├── architecture.md
│   └── sample_output.md
├── scripts/
│   └── demo_commands.sh
└── README.md
```

## Build C++ code

```bash
cd cpp_client_server
make
```

This creates:

```text
build/vpn_server
build/vpn_client
```

## Run C++ VPN Server

From `cpp_client_server` folder:

```bash
./build/vpn_server 9443 config/users.txt config/access_policy.txt
```

## Run C++ VPN Client

Open another terminal from `cpp_client_server` folder:

```bash
./build/vpn_client 127.0.0.1 9443 shankar demo-token-123 internal.app.local 443 "GET /health HTTP/1.1"
```

## Run Python tools

From project root:

```bash
cd python_tools
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=. python -m mini_vpn.audit_analyzer --input examples/sample_audit.log --output report.json
PYTHONPATH=. pytest -q
```

## C++ Skills Demonstrated

- C++17
- Linux socket programming
- TCP client-server communication
- Backend protocol design
- Session management
- Access policy enforcement
- Secure coding basics
- Structured logging
- Makefile-based build

## Python Skills Demonstrated

- Python automation
- Log analysis
- JSON report generation
- Config validation
- Unit testing
- CLI tooling
- Operational troubleshooting

## Resume / Naukri Project Description

Built a complete VPN-style client-server lab using C++ and Python. Implemented the core VPN client and server in C++ using Linux TCP socket programming, authentication, encrypted tunnel-style frames, virtual IP assignment, session management, heartbeat handling, access policy enforcement, and structured audit logging. Added Python automation tools for VPN audit log analysis, config validation, JSON reporting, and unit testing to demonstrate backend systems, network security, SSL-VPN concepts, and production troubleshooting workflows.

## GitHub Description

Complete educational VPN client-server lab using C++ and Python with TCP sockets, authentication, encrypted tunnel-style frames, virtual IP assignment, access policies, audit logging, and Python automation tools.

## Disclaimer

This project is for educational and portfolio purposes only. It does not create a real production VPN, modify OS routes, capture live traffic, bypass network controls, or provide unauthorized access.
