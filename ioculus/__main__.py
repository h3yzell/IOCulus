"""Allow running IOCulus directly via `python -m ioculus run <report.json>`."""
import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
