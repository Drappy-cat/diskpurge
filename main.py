"""
Entry point for DiskPurge.
Enforces Administrator UAC elevation by default unless --no-elevate or --no-browser is passed.
"""

import sys

from app import run_server
from core.cleaner import is_admin, restart_as_admin


def main():
    no_elevate = "--no-elevate" in sys.argv
    no_browser = "--no-browser" in sys.argv

    if not no_elevate and not no_browser and not is_admin():
        if restart_as_admin(extra_args=sys.argv[1:]):
            sys.exit(0)

    port_arg = None
    for arg in sys.argv[1:]:
        if arg.isdigit():
            port_arg = int(arg)
            break

    run_server(port=port_arg, auto_open_browser=not no_browser)


if __name__ == "__main__":
    main()
