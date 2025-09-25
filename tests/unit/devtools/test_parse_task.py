from __future__ import annotations

import textwrap

from karapace.devtools.parse_task import parse_steps, find_first_incomplete_step


def sample_task_md() -> str:
    return textwrap.dedent(
        """
        # OIDC Implementation Task List

        ---

        ### Step 1: Configuration and Core Interfaces

        **Goal:** Define config and interfaces

        **Tasks:**
        -   Do something

        **Quality Gates:**
        -   [x] Unit tests pass
        -   [x] Linting
        -   [x] Type checking

        ---

        ### Step 2: Auth File Format Extension and Sample Files

        **Goal:** Create sample auth files

        **Tasks:**
        -   Create files

        **Quality Gates:**
        -   [x] Unit tests
        -   [ ] Integration tests
        -   [x] Linting

        ---

        ### Step 3: Asynchronous JWKS Fetching with Caching and Circuit Breaker

        **Goal:** Implement JWKS fetching

        **Quality Gates:**
        -   [ ] Unit Tests
        -   [ ] Type Checking
        -   [ ] Linting
        """
    ).strip()


def test_parse_steps_basic():
    steps = parse_steps(sample_task_md())
    assert len(steps) == 3
    assert steps[0].number == 1
    assert steps[1].number == 2
    assert steps[2].number == 3
    assert steps[0].has_incomplete is False
    assert steps[1].has_incomplete is True
    assert steps[2].has_incomplete is True


def test_find_first_incomplete_step_prefers_lowest_number():
    step = find_first_incomplete_step(sample_task_md())
    assert step is not None
    assert step.number == 2
    assert "### Step 2:" in step.content


def test_all_complete_returns_none():
    md = textwrap.dedent(
        """
        # Title

        ---

        ### Step 1: Foo
        **Quality Gates:**
        -   [x] Done

        ---

        ### Step 2: Bar
        **Quality Gates:**
        -   [x] Also done
        """
    ).strip()
    assert find_first_incomplete_step(md) is None


