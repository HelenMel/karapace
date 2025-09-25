#!/bin/bash

# A script to run a "Software Engineer" AI agent that iteratively works on a
# task defined in a single issue file.

set -euo pipefail

# --- Default Configuration ---
DEFAULT_TIMEOUT=6000 # in seconds
DEFAULT_MODEL="sonnet-4.5"
INTERACTIVE_MODE=false


# --- Function to display usage ---
usage() {
   echo "Usage: $0 --issue <ISSUE_ID.md> [options]"
   echo ""
   echo "Required:"
   echo "  --issue <ISSUE_ID.md>     A markdown file containing the task, quality gates, and plan."
   echo "                              The agent will read and update this file."
   echo ""
   echo "Options:"
   echo "  --model <model_name>        Specify the AI model to use (default: ${DEFAULT_MODEL})."
   echo "  --scope <path>              Limit the agent's context to a specific path."
   echo "  --timeout <seconds>         Set a custom timeout for the agent (default: ${DEFAULT_TIMEOUT})."
   echo "  -i, --interactive           Run in interactive mode (no timeout, TTY mode)."
   echo "  -h, --help                  Show this help message."
   exit 1
}

# --- Parse Command-Line Arguments ---
ISSUE_FILE=""
SCOPE=""
TIMEOUT="${DEFAULT_TIMEOUT}"
MODEL="${DEFAULT_MODEL}"


while [[ "$#" -gt 0 ]]; do
   case $1 in
       --issue) ISSUE_FILE="$2"; shift ;;
       --model) MODEL="$2"; shift ;;
       --scope) SCOPE="$2"; shift ;;
       --timeout) TIMEOUT="$2"; shift ;;
       -i|--interactive) INTERACTIVE_MODE=true ;;
       -h|--help) usage ;;
       *) echo "Unknown parameter passed: $1"; usage ;;
   esac
   shift
done

# --- Validate Required Arguments ---
if [[ -z "$ISSUE_FILE" ]]; then
   echo "Error: --issue <ISSUE_ID.md> is a required argument." >&2
   usage
fi

if [[ ! -r "$ISSUE_FILE" ]]; then
   echo "Error: Issue file not found or not readable: ${ISSUE_FILE}" >&2
   exit 1
fi

# --- Validate Issue File Structure ---
echo "🔎 Validating issue file structure..." >&2
if ! grep -q -E "^# Task" "$ISSUE_FILE"; then
   echo "Error: Issue file '${ISSUE_FILE}' is missing the '# Task' heading." >&2
   exit 1
fi
if ! grep -q -E "^# Plan" "$ISSUE_FILE"; then
   echo "Error: Issue file '${ISSUE_FILE}' is missing the '# Plan' heading." >&2
   exit 1
fi
if ! grep -q -E "^# Quality Gates" "$ISSUE_FILE"; then
   echo "Error: Issue file '${ISSUE_FILE}' is missing the '# Quality Gates' heading." >&2
   exit 1
fi
echo "✅ Issue file structure is valid." >&2

# --- Construct the Prompt for the Agent ---
echo "⚙️  Constructing prompt for the agent..." >&2

ROLE_DESCRIPTION="You are an expert Senior Software Engineer. Your task is to read the provided issue file, execute the next logical step, and update it. You are precise and follow instructions perfectly."

# --- IMPROVED: Tools section moved BEFORE instructions and made more explicit ---
TOOLS_SECTION="
# VERIFICATION TOOLS (MANDATORY)

After implementing changes and BEFORE marking any plan step as complete, you MUST run the following verification commands:

## 1. Unit Testing
**Command:** \`python -m pytest <test_file_path>\`
**Purpose:** Verify that all unit tests pass
**Example:** \`python -m pytest tests/unit/test_auth.py tests/unit/test_config.py\`
**When:** Run after any code changes to verify functionality
**Requirement:** All tests must pass with 0 failures

## 2. Type Checking
**Command:** \`python -m mypy <path_to_modified_files>\`
**Purpose:** Perform static type checking to catch type errors
**Example:** \`python -m mypy src/karapace/core/auth.py src/karapace/core/config.py\`
**When:** Run after modifying any Python files
**Requirement:** 0 type errors (ignore external library import errors)
**Scope:** Only check files within the current scope of changes

## 3. Linting
**Command:** \`ruff check <path_to_modified_files>\`
**Purpose:** Check code style and catch common errors
**Example:** \`ruff check src/karapace/core/auth.py src/karapace/core/config.py\`
**When:** Run after modifying any Python files
**Requirement:** 0 linting errors
**Alternative:** If ruff is not available, use \`flake8 <path>\` or \`pylint <path>\`

## 4. Regression Testing (Optional)
**Command:** \`make unit-tests\`
**Purpose:** Run the full unit test suite to ensure no regressions
**When:** Use when changes might affect multiple modules

## 5. Integration Testing (Optional)
**Command:** \`make integration-tests\`
**Purpose:** Run the full integration test suite
**When:** Use when changes affect API endpoints or system integration

---

**CRITICAL:** These verification tools are NOT optional. Every quality gate mentioned in the issue file MUST be verified using the corresponding tool. Do not skip verification steps.
"

INSTRUCTIONS="Your primary goal is to iteratively complete the task described in the issue file ${ISSUE_FILE}.
You can modify this file, it will help you to complete the task and track progress.

**Your instructions are:**
1.  **Analyze the context:** Read the entire issue file content provided in file ${ISSUE_FILE}.
2.  **Execute the next step:** Identify the next incomplete step (\`- [ ]\`) in the '# Plan' section of file ${ISSUE_FILE}.
3.  **Perform the work:** Complete the action required by that step.
4.  **Verify your changes:** BEFORE marking the step complete, you MUST:
    a. Run the verification tools listed in the VERIFICATION TOOLS section above
    b. Ensure all quality gates mentioned in the '# Quality Gates' section are satisfied
    c. Fix any errors or issues discovered during verification
    d. Re-run verification tools until all checks pass
5.  **Update the status:** Only after verification passes, modify the plan by changing the step's status from incomplete (\`- [ ]\`) to complete (\`- [x]\`) in file ${ISSUE_FILE}.
6.  **Document your work:** Place a summary of your work (e.g., code, analysis, verification results) under the '# Implementation' section. Subsection '## Summary' is mandatory, but other subsections like '## Changed files' and '## Details' are welcome. If this section doesn't exist, create it at the end of the file. Include:
    - List of changed files
    - Summary of changes
    - **Verification results:** Output from running the verification tools (tests, mypy, linting)
7.  **Check the quality gates:** Verify that ALL quality gates in the '# Quality Gates' section of file ${ISSUE_FILE} are met by running the appropriate verification tools.
8.  **Execute the next step:** Repeat the process, starting from step 2, until all steps are completed.

If all steps are completed and all quality gates pass, you can stop the process and return line 'All steps are completed.'
"

SCOPE_INSTRUCTION=""
if [[ -n "$SCOPE" ]]; then
   SCOPE_INSTRUCTION="IMPORTANT: Limit your analysis and code generation strictly to the following path and its subdirectories: ${SCOPE}"
fi

# Assemble the final prompt with improved ordering
FULL_PROMPT="
# ROLE
${ROLE_DESCRIPTION}

${TOOLS_SECTION}

# INSTRUCTIONS
${INSTRUCTIONS}

# SCOPE
${SCOPE_INSTRUCTION:-"No specific scope limitation."}
"


# --- Execute the Agent ---
if [[ "$INTERACTIVE_MODE" == "true" ]]; then
   echo "🚀 Starting cursor-agent in interactive mode with model '${MODEL}'..." >&2
   AGENT_OUTPUT=""
   AGENT_EXIT_CODE=0
   
   # Ensure the child sees the real terminal
   exec </dev/tty >/dev/tty 2>&1
   
   # In interactive mode, we still capture output to check for completion
   cursor-agent "${FULL_PROMPT}" --model "${MODEL}"
   AGENT_EXIT_CODE=$?
   echo "🤖 Interactive session completed."
else
   echo "🚀 Starting cursor-agent with model '${MODEL}' and a timeout of ${TIMEOUT} seconds..." >&2
   AGENT_OUTPUT=""
   AGENT_EXIT_CODE=0
   
   AGENT_OUTPUT=$(timeout "${TIMEOUT}" cursor-agent -p --force "${FULL_PROMPT}" --model "${MODEL}" --output-format text) || AGENT_EXIT_CODE=$?
   echo "🤖 HERE IS A RESPONSE: '${AGENT_OUTPUT}'..."
fi

# --- Process the Result ---
if [[ "$INTERACTIVE_MODE" == "true" ]]; then
   # In interactive mode, check for completion and exit accordingly
   if [[ "$AGENT_EXIT_CODE" -ne 0 ]]; then
      echo "❌ Interactive session failed with exit code ${AGENT_EXIT_CODE}." >&2
      exit "$AGENT_EXIT_CODE"
   else
      echo "✅ Interactive session completed successfully."
      exit 0
   fi
else
   # Non-interactive mode processing
   if [[ "$AGENT_EXIT_CODE" -eq 124 ]]; then
      echo "❌ Error: Agent exceeded the timeout of ${TIMEOUT} seconds." >&2
      exit 124
   elif [[ "$AGENT_EXIT_CODE" -ne 0 ]]; then
      echo "❌ Error: Agent failed with exit code ${AGENT_EXIT_CODE}." >&2
      exit 2
   fi

   if [[ "$AGENT_OUTPUT" == *"All steps are completed"* ]]; then
      echo "✅ All steps are completed. Stopping the process."
      exit 0
   fi

   # --- Success ---
   echo "❌ Error: Unknown error, not all steps are completed." >&2
   exit 1
fi
