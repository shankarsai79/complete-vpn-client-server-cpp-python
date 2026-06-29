from mini_vpn.config_validator import validate_users_file, validate_policy_file


def test_validate_users_file(tmp_path):
    users = tmp_path / "users.txt"
    users.write_text("shankar:demo-token-123\ninvalid_line\n")

    errors = validate_users_file(str(users))

    assert len(errors) == 1
    assert "username:token" in errors[0]


def test_validate_policy_file(tmp_path):
    policy = tmp_path / "policy.txt"
    policy.write_text("allow|ALLOW|internal.app.local|443|ok\nbad|BLOCK|x|443|bad action\n")

    errors = validate_policy_file(str(policy))

    assert len(errors) == 1
    assert "ALLOW or DENY" in errors[0]
