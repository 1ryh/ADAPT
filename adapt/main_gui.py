"""Entry point of ``ADAPT.exe`` (windowed GUI build).

Files passed on the command line (for example via drag & drop onto the exe
or "Open with") are queued for analysis.
"""

import multiprocessing
import sys


def main() -> int:
    multiprocessing.freeze_support()
    from adapt.gui.app import run

    return run(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
