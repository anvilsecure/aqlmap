"""Main entry point for aqlmap when run as a module."""

import os
import sys

# Add parent directory to path so relative imports work
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aqlmap.cli import main

if __name__ == "__main__":
    sys.exit(main())
