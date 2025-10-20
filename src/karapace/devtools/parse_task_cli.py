from __future__ import annotations

import argparse
import os
import sys
from typing import Optional

from .parse_task import find_first_incomplete_step


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Extract first incomplete step from TASK.md-like file")
    parser.add_argument("--task-file", required=True, help="Path to TASK.md")
    parser.add_argument(
        "--output-file",
        required=False,
        help="If provided, writes the full step content to this file (overwrites if exists)",
    )
    args = parser.parse_args(argv)

    if not os.path.isfile(args.task_file):
        print(f"Error: Task file not found: {args.task_file}", file=sys.stderr)
        return 2

    with open(args.task_file, "r", encoding="utf-8") as f:
        task_text = f.read()

    step = find_first_incomplete_step(task_text)
    if step is None:
        print("ALL_COMPLETE")
        return 0

    if args.output_file:
        with open(args.output_file, "w", encoding="utf-8") as out:
            out.write(step.content)

    # Print step number on stdout so shell scripts can capture it easily
    print(step.number)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


