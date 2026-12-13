"""Allow execution via `python3 -m crypto_sec_agent`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
