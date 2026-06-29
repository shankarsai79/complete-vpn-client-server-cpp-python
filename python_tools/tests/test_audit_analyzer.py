from mini_vpn.audit_analyzer import analyze_events


def test_analyze_events():
    events = [
        {"event": "AUTH_SUCCESS", "username": "shankar"},
        {"event": "TUNNEL_DATA", "username": "shankar", "decision": "ALLOW", "destination": "internal.app.local", "destination_port": 443},
        {"event": "TUNNEL_DATA", "username": "shankar", "decision": "DENY", "destination": "admin.console.local", "destination_port": 443},
    ]

    report = analyze_events(events)

    assert report["total_events"] == 3
    assert report["auth_success"] == 1
    assert report["allowed"] == 1
    assert report["denied"] == 1
    assert "shankar" in report["unique_users"]
    assert "admin.console.local:443" in report["denied_destinations"]
