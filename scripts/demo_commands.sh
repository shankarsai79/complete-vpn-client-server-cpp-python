#!/usr/bin/env bash

set -e

echo "Build C++:"
echo "cd cpp_client_server && make"
echo ""
echo "Run server:"
echo "./build/vpn_server 9443 config/users.txt config/access_policy.txt"
echo ""
echo "Run client:"
echo "./build/vpn_client 127.0.0.1 9443 shankar demo-token-123 internal.app.local 443 'GET /health HTTP/1.1'"
echo ""
echo "Analyze logs with Python:"
echo "cd ../python_tools"
echo "PYTHONPATH=. python -m mini_vpn.audit_analyzer --input ../cpp_client_server/vpn_audit.log --output vpn_report.json"
