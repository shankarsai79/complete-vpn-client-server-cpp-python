from typing import List, Dict, Any


def validate_users_file(path: str) -> List[str]:
    errors: List[str] = []

    with open(path, "r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            line = line.strip()

            if not line or line.startswith("#"):
                continue

            parts = line.split(":")
            if len(parts) != 2:
                errors.append(f"Line {line_number}: user entry must be username:token")
                continue

            username, token = parts
            if not username:
                errors.append(f"Line {line_number}: username cannot be empty")
            if len(token) < 8:
                errors.append(f"Line {line_number}: token should be at least 8 characters")

    return errors


def validate_policy_file(path: str) -> List[str]:
    errors: List[str] = []

    with open(path, "r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            line = line.strip()

            if not line or line.startswith("#"):
                continue

            parts = line.split("|")
            if len(parts) != 5:
                errors.append(f"Line {line_number}: policy must have 5 pipe-separated fields")
                continue

            name, action, destination, port, reason = parts

            if action not in {"ALLOW", "DENY"}:
                errors.append(f"Line {line_number}: action must be ALLOW or DENY")

            if not destination:
                errors.append(f"Line {line_number}: destination cannot be empty")

            try:
                parsed_port = int(port)
                if parsed_port < 0 or parsed_port > 65535:
                    errors.append(f"Line {line_number}: port must be between 0 and 65535")
            except ValueError:
                errors.append(f"Line {line_number}: port must be a number")

            if not reason:
                errors.append(f"Line {line_number}: reason cannot be empty")

    return errors


def validate_all(users_path: str, policy_path: str) -> Dict[str, Any]:
    user_errors = validate_users_file(users_path)
    policy_errors = validate_policy_file(policy_path)

    return {
        "valid": not user_errors and not policy_errors,
        "user_errors": user_errors,
        "policy_errors": policy_errors
    }
