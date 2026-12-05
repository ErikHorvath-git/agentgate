"""A fake service entry point for the demo."""

from config import settings


def main() -> None:
    print(f"deploying from {settings.BUILD_HOST}")


if __name__ == "__main__":
    main()
