#!/bin/bash


# A script to run a "Software Engineer" AI agent that iteratively works on a
# task defined in a single issue file.


set -euo pipefail


# --- Default Configuration ---
DEFAULT_TIMEOUT=6000 # in seconds
DEFAULT_MODEL="sonnet-4"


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


# --- Read the entire content of the issue file ---
ISSUE_CONTENT=$(cat "${ISSUE_FILE}")


# --- Construct the Prompt for the Agent ---
echo "⚙️  Constructing prompt for the agent..." >&2


ROLE_DESCRIPTION="You are an expert Senior Software Engineer. Your task is to read the provided issue file, execute the next logical step, and update it. You are precise and follow instructions perfectly."


INSTRUCTIONS="Your primary goal is to iteratively complete the task described in the issue file ${ISSUE_FILE}.
You can modify this file, it will help you to complete the task and track progress.
**Your instructions are:**
1.  **Analyze the context:** Read the entire issue file content provided in file ${ISSUE_FILE}.
2.  **Execute the next step:** Identify the next incomplete step (\`- [ ]\`) in the '# Plan' section of file ${ISSUE_FILE}.
3.  **Perform the work:** Complete the action required by that step.
4.  **Update the status:** Modify the plan by changing the step's status from incomplete (\`- [ ]\`) to complete (\`- [x]\`) in file ${ISSUE_FILE}.
5.  **Document your work:** Place an summary of your work (e.g., code, analysis, etc.) under the '# Implementation' section. If this section doesn't exist, create it at the end of the file. Include list of changed files and a summary of the changes.
"




SCOPE_INSTRUCTION=""
if [[ -n "$SCOPE" ]]; then
   SCOPE_INSTRUCTION="IMPORTANT: Limit your analysis and code generation strictly to the following path and its subdirectories: ${SCOPE}"
fi


# Assemble the final prompt, wrapping the issue content with instructions.
FULL_PROMPT="
# ROLE
${ROLE_DESCRIPTION}


# INSTRUCTIONS
${INSTRUCTIONS}


# SCOPE
${SCOPE_INSTRUCTION:-"No specific scope limitation."}
"
FULL_PROMPT="${FULL_PROMPT//$'\n'/}"


# --- Execute the Agent ---
echo "🚀 Starting cursor-agent with model '${MODEL}' and a timeout of ${TIMEOUT} seconds..." >&2


AGENT_OUTPUT=""
AGENT_EXIT_CODE=0


AGENT_OUTPUT=$(timeout "${TIMEOUT}" cursor-agent -p --force "${FULL_PROMPT}" --model "${MODEL}" --output-format text) || AGENT_EXIT_CODE=$?
echo "🤖 HERE IS A RESPONSE: '${AGENT_OUTPUT}'..."


# --- Process the Result ---
if [[ "$AGENT_EXIT_CODE" -eq 124 ]]; then
   echo "❌ Error: Agent exceeded the timeout of ${TIMEOUT} seconds." >&2
   exit 1
elif [[ "$AGENT_EXIT_CODE" -ne 0 ]]; then
   echo "❌ Error: Agent failed with exit code ${AGENT_EXIT_CODE}." >&2
   exit 1
elif [[ -z "$AGENT_OUTPUT" ]]; then
   echo "❌ Error: Agent produced no output. The issue file will not be updated." >&2
   exit 1
fi


# --- Success ---
echo "✅ Task step completed. Updating issue file: ${ISSUE_FILE}" >&2


# Overwrite the original issue file with the agent's updated output
#echo "${AGENT_OUTPUT}" > "${ISSUE_FILE}"


# Return result in standard output for visibility
echo "${AGENT_OUTPUT}"


exit 0

