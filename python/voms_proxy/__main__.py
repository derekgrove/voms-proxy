"""Entry point for `python -m voms_proxy`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
