"""
Parser utilities for extracting steps from a TASK.md-like document.

Responsibilities:
- Split the task file into ordered steps ("### Step N: <title>")
- For each step, detect incomplete checklist items (lines beginning with "-   [ ]")
- Return the first step that has any incomplete items, along with its step number and full step content

This module is intentionally dependency-free and uses simple parsing tailored to the
format used in the project's `TASK.md`.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable, List, Optional, Tuple


STEP_HEADER_RE = re.compile(r"^###\s+Step\s+(\d+):\s*(.*)$")
SECTION_SEPARATOR_RE = re.compile(r"^---\s*$")
INCOMPLETE_BOX_RE = re.compile(r"^-\s{3}\[ \]", re.ASCII)
COMPLETE_BOX_RE = re.compile(r"^-\s{3}\[x\]", re.IGNORECASE | re.ASCII)


@dataclass(frozen=True)
class Step:
    """
    Represents a parsed step block from TASK.md.

    Attributes:
        number: The numeric step identifier (ascending order)
        title: The step title text
        content_lines: Full content lines for this step including header and until the next separator
        has_incomplete: True if any checklist item line begins with "-   [ ]" in the step block
    """

    number: int
    title: str
    content_lines: Tuple[str, ...]
    has_incomplete: bool

    @property
    def content(self) -> str:
        """Return the full text for this step, preserving original newlines."""
        return "\n".join(self.content_lines)


def _iter_step_blocks(lines: List[str]) -> Iterable[Tuple[int, str, List[str]]]:
    """
    Yield step blocks as (step_number, title, block_lines).

    A step starts at a header matching "### Step N: ..." and continues until the
    next top-level section separator line "---" or end-of-file.
    """
    i = 0
    n = len(lines)
    while i < n:
        match = STEP_HEADER_RE.match(lines[i])
        if not match:
            i += 1
            continue

        step_num = int(match.group(1))
        title = match.group(2).strip()
        block_start = i

        i += 1
        while i < n and not SECTION_SEPARATOR_RE.match(lines[i]):
            i += 1
        block_end = i  # exclusive

        yield step_num, title, lines[block_start:block_end]

        # If we stopped at a separator line, skip it before continuing
        if i < n and SECTION_SEPARATOR_RE.match(lines[i]):
            i += 1


def _detect_incomplete(block_lines: Iterable[str]) -> bool:
    """
    Return True if any line in the block represents an incomplete checklist item,
    defined as beginning with "-   [ ]" (dash, three spaces, open bracket, space, close bracket).
    """
    for ln in block_lines:
        if INCOMPLETE_BOX_RE.match(ln):
            return True
    return False


def _normalize_newlines(text: str) -> List[str]:
    # Preserve original line endings as lines; strip trailing \r for safety.
    return [line.rstrip("\r") for line in text.split("\n")]


def parse_steps(task_markdown: str) -> List[Step]:
    """
    Parse the entire TASK.md content into a list of Step objects in document order.

    Args:
        task_markdown: Raw markdown text of the task file.

    Returns:
        A list of Step objects ordered as they appear in the file.
    """
    lines = _normalize_newlines(task_markdown)
    steps: List[Step] = []
    for num, title, block_lines in _iter_step_blocks(lines):
        has_incomplete = _detect_incomplete(block_lines)
        steps.append(
            Step(
                number=num,
                title=title,
                content_lines=tuple(block_lines),
                has_incomplete=has_incomplete,
            )
        )
    return steps


def find_first_incomplete_step(task_markdown: str) -> Optional[Step]:
    """
    Find and return the first step with any incomplete checklist item.

    The search is performed in ascending order of appearance. A step is considered
    for selection if any of its lines starts with "-   [ ]". Steps with zero
    incomplete items (even if they contain completed items) are skipped.

    Args:
        task_markdown: Raw markdown text of the task file.

    Returns:
        The first incomplete Step, or None if all steps are complete or no steps found.
    """
    steps = parse_steps(task_markdown)
    # Sort by step number to guarantee ascending order even if the file is out-of-order
    steps_sorted = sorted(steps, key=lambda s: s.number)
    for step in steps_sorted:
        if step.has_incomplete:
            return step
    return None


