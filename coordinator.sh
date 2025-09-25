#!/bin/bash


# A coordinator script that uses an LLM to find the next task, delegates it to
# an AI agent, and uses an LLM again to update the master task file upon success.


set -euo pipefail


# --- Default Configuration ---
DEFAULT_MODEL="sonnet-4"


# --- Function to display usage ---
usage() {
   echo "Usage: $0 --task-file <MASTER_TASK.md> [options]"
   echo ""
   echo "Required:"
   echo "  --task-file <file>   The master markdown file with the project's task list."
   echo ""
   echo "Options:"
   echo "  --model <model_name>   Specify the AI model for all agent calls (default: ${DEFAULT_MODEL})."
   echo "  -h, --help           Show this help message."
   exit 1
}


# --- Parse Command-Line Arguments ---
TASK_FILE=""
MODEL="${DEFAULT_MODEL}"


while [[ "$#" -gt 0 ]]; do
   case $1 in
       --task-file) TASK_FILE="$2"; shift ;;
       --model) MODEL="$2"; shift ;;
       -h|--help) usage ;;
       *) echo "Unknown parameter passed: $1"; usage ;;
   esac
   shift
done


# --- Validate Required Arguments ---
if [[ -z "$TASK_FILE" ]]; then
   echo "Error: --task-file is a required argument." >&2
   usage
fi


if [[ ! -f "$TASK_FILE" ]]; then
   echo "Error: Task file not found: ${TASK_FILE}" >&2
   exit 1
fi


# --- 1. Generate an Issue File from the Task File ---
echo "🤖 Asking LLM to generate a structured issue file ..."


GENERATOR_PROMPT="You are a technical project manager.
Your task is to convert a detailed step description into a structured issue file.


**Instructions:**
1.  Read and analyze the markdown file '${TASK_FILE}' content.
2.  Find the first section that starts with '### ' and contains an unchecked quality gate or tasks ('- [ ]').
3.  Extract a section number from the founded section.
3.  Create a new issue file with the name 'ISSUE_[SECTION_NUMBER].md'. and the following structure:
a)'# Task' section with the high-level goal described in the founded section.
b)'# Plan' section with the tasks described in the founded section.
c)'# Quality Gates' section with the quality gates described in the founded section.
4.  Your output MUST be only the markdown content for the new issue file. Do not include any other text or explanation.
If all instructions are completed, respond with a line 'New task file created: 'ISSUE_[SECTION_NUMBER].md' and exit with a code 0.
If there is an error, respond with a line 'Error: [ERROR_MESSAGE]' and exit with a code 1.
"


GENERATOR_PROMPT="${GENERATOR_PROMPT//$'\n'/}"


echo "🤖 HERE IS A PROMPT: '${GENERATOR_PROMPT}'..."


# Call the agent to generate the issue file.
AGENT_GENERATED_ISSUE=$(cursor-agent -p "${GENERATOR_PROMPT}" --model "${MODEL}" --output-format text)
echo "🤖 HERE IS A RESPONSE: '${AGENT_GENERATED_ISSUE}'..."
if [ $? -eq 0 ]; then
   ISSUE_FILE=$(echo "${AGENT_GENERATED_ISSUE}" | grep "New task file created: " | cut -d':' -f2- | sed 's/^[ \t]*//')
   echo "✅ Successfully generated '${ISSUE_FILE}'."
else
   echo "❌ Error: The LLM failed to generate an issue file." >&2
   exit 1
fi


# commit the issue file
git add "${ISSUE_FILE}"
git commit -m "Add issue file for task ${ISSUE_FILE}"


# --- 2. Trigger the Engineer Agent ---
echo "🚀 Handing off '${ISSUE_FILE}' to the engineer agent..."


# Pass the --model parameter down to the engineer agent script.
./run-sw-engineer-agent.sh --issue "${ISSUE_FILE}" --model "${MODEL}"
if [ $? -eq 0 ]; then
   echo "✅ Engineer agent completed the task successfully."
   exit 0
else
   echo "❌ Error: The engineer agent failed to complete the task in '${ISSUE_FILE}'. Please review the file for details." >&2
   exit 1
fi


# --- 3. Review the Code ---
echo "🤖 Reviewing the code in '${ISSUE_FILE}'..."


./code-reviewer.sh --issue "${ISSUE_FILE}" --model "${MODEL}"
if [ $? -eq 0 ]; then
   echo "✅ Code reviewer completed the task successfully."
   exit 0
fi


# --- 4. Use LLM to Mark the Step as Completed ---
echo "🤖 Asking LLM to mark step as completed in '${TASK_FILE}'..."


# Refresh the master task content in case of any concurrent manual changes.
MASTER_TASK_CONTENT=$(cat "${TASK_FILE}")


UPDATER_PROMPT=$(cat <<EOF
You are a file editing bot. Your task is to update a markdown file ${TASK_FILE} by marking a specific section as complete.
A section to complete is provided in the file ${ISSUE_FILE} in the '# Plan' section.


**Instructions:**
1.  Find the title of the section, using the title from the file ${ISSUE_FILE} in the '# Plan' section.
2.  Find the section that begins with the exact title provided in the file ${TASK_FILE}.
3.  Within that section ONLY, change every instance of an incomplete checklist item ('- [ ]') to a completed one ('- [x]').
4.  Do not modify any other part of the file.


**SECTION TITLE TO COMPLETE:** ${STEP_TITLE}
EOF
)


UPDATED_TASK_CONTENT=$(cursor-agent -p "${UPDATER_PROMPT}" --model "${MODEL}")


if [[ -z "$UPDATED_TASK_CONTENT" ]]; then
   echo "❌ Error: The LLM failed to update the task file. No content was returned." >&2
   exit 1
fi


# Overwrite the original task file with the LLM's updated version.
echo "${UPDATED_TASK_CONTENT}" > "${TASK_FILE}"
echo "✅ Successfully updated '${TASK_FILE}'."


# --- 5. Cleanup ---
rm "${ISSUE_FILE}"
echo "✨ Coordinator finished."

