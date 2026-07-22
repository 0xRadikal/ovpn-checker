#!/usr/bin/env python3
"""Thin entry point so the tool can be run as `python ovpn_checker.py`."""
import sys

from ovpn_checker.cli import main

if __name__ == "__main__":
    sys.exit(main())
