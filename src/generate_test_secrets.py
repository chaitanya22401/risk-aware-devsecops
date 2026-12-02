
import secrets
from pathlib import Path
from datetime import datetime, timezone


def generate_test_secrets(count=2):
    """Generate synthetic API keys for Gitleaks testing."""

    output_dir = Path("reports")
    output_dir.mkdir(parents=True, exist_ok=True)

    output_file = output_dir / "gitleaks-demo-secrets.txt"

    generated_secrets = []

    for number in range(1, count + 1):
        random_value = secrets.token_hex(12)

        generated_secrets.append(
            f"DEMO_API_KEY_{number}=DEMO_{random_value.upper()}"
        )

    with output_file.open("w", encoding="utf-8") as file:
        file.write(
            "# Synthetic credentials generated for security testing\n"
        )
        file.write(
            f"# Generated at: {datetime.now(timezone.utc).isoformat()}\n"
        )

        for secret in generated_secrets:
            file.write(secret + "\n")

    print(f"Generated {len(generated_secrets)} synthetic test credentials.")
    print(f"Output: {output_file}")


if __name__ == "__main__":
    generate_test_secrets()
