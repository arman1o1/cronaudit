"""Allow running `python -m cronaudit`."""

from __future__ import annotations

from .cli import entrypoint

if __name__ == "__main__":
    entrypoint()
