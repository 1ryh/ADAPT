"""Entry point of ``adapt-cli.exe`` (console build)."""

import multiprocessing
import sys


def main() -> int:
    multiprocessing.freeze_support()
    from adapt.cli import main as cli_main

    return cli_main()


if __name__ == "__main__":
    sys.exit(main())
