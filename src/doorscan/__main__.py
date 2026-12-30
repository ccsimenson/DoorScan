"""Allow `python3 -m doorscan` execution."""

from doorscan.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
