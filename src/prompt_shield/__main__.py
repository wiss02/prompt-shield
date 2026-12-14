"""Allow `python3 -m prompt_shield` execution."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
