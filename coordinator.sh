#!/bin/bash


# A coordinator script that uses an LLM to find the next task, delegates it to
# an AI agent, and uses an LLM again to update the master task file upon success.


set -euo pipefail


# --- Default Configuration ---
DEFAULT_IMPLEMENTATION_MODEL="sonnet-4.5"
DEFAULT_VALIDATION_MODEL="gpt-5"
INTERACTIVE_MODE=false
CONTINUE_MODE=false


# --- Function to display usage ---
usage() {
   echo "Usage: $0 --task-file <MASTER_TASK.md> [options]"
   echo ""
   echo "Required:"
   echo "  --task-file <file>   The master markdown file with the project's task list."
   echo ""
   echo "Options:"
   echo "  --implementation-model <model_name>   Specify the AI model for implementation tasks (default: ${DEFAULT_IMPLEMENTATION_MODEL})."
   echo "  --validation-model <model_name>      Specify the AI model for validation and review tasks (default: ${DEFAULT_VALIDATION_MODEL})."
   echo "  --continue                           Skip ISSUE file creation and jump straight to engineer agent and code reviewer."
   echo "  -i, --interactive                    Run in interactive mode (no timeout, TTY mode)."
   echo "  -h, --help                           Show this help message."
   exit 1
}


# --- Global variables ---
TASK_FILE=""
IMPLEMENTATION_MODEL="${DEFAULT_IMPLEMENTATION_MODEL}"
VALIDATION_MODEL="${DEFAULT_VALIDATION_MODEL}"

# --- Function to validate arguments and setup ---
validate_arguments() {
   # Parse Command-Line Arguments
   while [[ "$#" -gt 0 ]]; do
      case $1 in
          --task-file) TASK_FILE="$2"; shift 2 ;;
          --implementation-model) IMPLEMENTATION_MODEL="$2"; shift 2 ;;
          --validation-model) VALIDATION_MODEL="$2"; shift 2 ;;
          --continue) CONTINUE_MODE=true; shift ;;
          -i|--interactive) INTERACTIVE_MODE=true; shift ;;
          -h|--help) usage ;;
          *) echo "Unknown parameter passed: $1"; usage ;;
      esac
   done

   # Validate Required Arguments
   if [[ -z "$TASK_FILE" ]]; then
      echo "Error: --task-file is a required argument." >&2
      usage
   fi

   if [[ ! -f "$TASK_FILE" ]]; then
      echo "Error: Task file not found: ${TASK_FILE}" >&2
      exit 1
   fi
}


# --- Function to create or find issue file ---
create_or_find_issue() {
   # Check for existing ISSUE file first
   if [[ "$CONTINUE_MODE" == "true" ]]; then
      echo "🔄 Continue mode: Looking for existing ISSUE file..."
      
      # Find the most recent ISSUE file
      ISSUE_FILE=$(ls ISSUE_*.md 2>/dev/null | sort -V | tail -1)
      
      if [[ -z "$ISSUE_FILE" ]]; then
         echo "❌ Error: No ISSUE_*.md file found in current directory." >&2
         echo "   Use without --continue to generate a new issue file first." >&2
         exit 1
      fi
      
      echo "✅ Found existing issue file: ${ISSUE_FILE}"
   else
      # Find the most recent ISSUE file
      set +e
      ISSUE_FILE=$(ls ISSUE_*.md 2>/dev/null | sort -V | tail -1)
      set -e
      
      if [[ -n "$ISSUE_FILE" ]]; then
         echo "✅ Found existing issue file: ${ISSUE_FILE}"
      else
         # --- No existing ISSUE file, create one ---
         echo "🔎 Locating first incomplete step via Python parser..."

         PARSER="python -m karapace.devtools.parse_task_cli --task-file ${TASK_FILE} --output-file .step.tmp"
         set +e
         STEP_RESULT=$(eval ${PARSER})
         EXIT_CODE=$?
         set -e

         if [ ${EXIT_CODE} -ne 0 ]; then
            echo "❌ Error: Parser failed with exit code ${EXIT_CODE}." >&2
            exit ${EXIT_CODE}
         fi

         if [ "${STEP_RESULT}" = "ALL_COMPLETE" ]; then
            echo "✅ All tasks in '${TASK_FILE}' are complete. Nothing to do."
            exit 0
         fi

         STEP_NUM=${STEP_RESULT}
         if ! echo "${STEP_NUM}" | grep -qE '^[0-9]+$'; then
            echo "❌ Error: Parser returned unexpected output: '${STEP_RESULT}'" >&2
            exit 1
         fi

         echo "✅ Found first incomplete step: Step ${STEP_NUM}"

         # --- Ask LLM to generate ISSUE_N.md from the extracted step content ---
         ISSUE_FILE="ISSUE_${STEP_NUM}.md"
         echo "📝 Generating ${ISSUE_FILE} from step content..."

         STEP_CONTENT=$(cat .step.tmp)

         READABLE_PROMPT=$(cat <<'EOF'
You are a file generation bot. You are given one step's full markdown content from a master task file. Generate an issue file with exactly three top-level sections:

- '# Task': a concise, generalized description of the problem and goal of this step, distilled from the provided content. You may paraphrase, but do not introduce information not present in the step.
- '# Plan': a bullet list of sub-steps to complete this step. Prefer using existing task bullets if present; otherwise infer clear, actionable bullets from the prose. Keep wording faithful to the step.
- '# Quality Gates': a checklist of verification items. If checkboxes exist in the step, include them verbatim with their current states. If none are present, leave this section with no items.

Rules:
- Keep only these three sections in the output; no other content.
- Preserve checkboxes' mark states (e.g., '-   [ ]', '-   [x]') and indentation.
- Do not include the original '### Step N:' header or any trailing '---' separator.
- Do not add content beyond what can be inferred from the provided step.
EOF
         )

         FULL_PROMPT="${READABLE_PROMPT}

--- BEGIN STEP CONTENT ---
${STEP_CONTENT}
--- END STEP CONTENT ---"

         # Append a critical instruction to write result to the target file and avoid unrelated stdout
         FULL_PROMPT="${FULL_PROMPT}

\nCRITICAL OUTPUT REQUIREMENT:\n\n- You MUST write the complete issue content to the file named '${ISSUE_FILE}' in the current working directory.\n- Do NOT print the issue content to stdout; only write to the file.\n- Overwrite the file if it exists.\n"

         FULL_PROMPT_SINGLELINE=${FULL_PROMPT//$'\n'/}

         cursor-agent -p --force "${FULL_PROMPT_SINGLELINE}" --model "${IMPLEMENTATION_MODEL}" --output-format text

         if [[ ! -s "${ISSUE_FILE}" ]]; then
            echo "❌ Error: Failed to generate ${ISSUE_FILE}." >&2
            exit 1
         fi

         rm -f .step.tmp

         echo "✅ Generated '${ISSUE_FILE}' for Step ${STEP_NUM}."

         # commit the issue file
         git add "${ISSUE_FILE}"
         git commit -m "Add issue file for task ${ISSUE_FILE}"
      fi
   fi
}


# --- Function to run engineer agent and review loop ---
run_engineer_and_review() {
   echo "🚀 Starting engineer agent and code review loop..."

   # Configuration for retry logic
   MAX_RETRIES=5
   RETRY_COUNT=0

   while [ $RETRY_COUNT -lt $MAX_RETRIES ]; do
      echo "🔄 Attempt $((RETRY_COUNT + 1))/$MAX_RETRIES"
      
      # --- 2a. Trigger the Engineer Agent ---
      echo "🚀 Handing off '${ISSUE_FILE}' to the engineer agent..."
      
      # Pass the --model parameter and interactive mode down to the engineer agent script.
      if [[ "$INTERACTIVE_MODE" == "true" ]]; then
         ./sw-engineer-agent.sh --issue "${ISSUE_FILE}" --model "${IMPLEMENTATION_MODEL}" --interactive
      else
         ./sw-engineer-agent.sh --issue "${ISSUE_FILE}" --model "${IMPLEMENTATION_MODEL}"
      fi
      if [ $? -ne 0 ]; then
         echo "❌ Error: The engineer agent failed to complete the task in '${ISSUE_FILE}'. Please review the file for details." >&2
         exit 1
      fi
      echo "✅ Engineer agent completed the task successfully."
      
      # --- 2b. Review the Code ---
      echo "🤖 Reviewing the code in '${ISSUE_FILE}'..."
      
      # Pass the interactive mode down to the code reviewer script.
      if [[ "$INTERACTIVE_MODE" == "true" ]]; then
         ./code-reviewer.sh --issue "${ISSUE_FILE}" --model "${VALIDATION_MODEL}" --evaluate --interactive
      else
         ./code-reviewer.sh --issue "${ISSUE_FILE}" --model "${VALIDATION_MODEL}" --evaluate
      fi
      if [ $? -eq 0 ]; then
         echo "✅ Code reviewer completed the task successfully."
         break
      else
         echo "❌ Code review failed. Retrying..."
         RETRY_COUNT=$((RETRY_COUNT + 1))
         if [ $RETRY_COUNT -ge $MAX_RETRIES ]; then
            echo "❌ Error: Maximum retry attempts ($MAX_RETRIES) reached. Code review still failing." >&2
            exit 1
         fi
      fi
   done
}


# --- Function to update task file ---
update_task_file() {
   echo "🤖 Asking LLM to mark step as completed in '${TASK_FILE}'..."

   # Extract the section number from the issue file name
   SECTION_NUMBER=$(echo "${ISSUE_FILE}" | sed 's/ISSUE_\([0-9]*\)\.md/\1/')
   if [[ -z "$SECTION_NUMBER" ]]; then
      echo "❌ Error: Could not extract section number from '${ISSUE_FILE}'." >&2
      exit 1
   fi
   echo "📋 Section number to complete: '${SECTION_NUMBER}'"

   UPDATER_PROMPT=$(cat <<EOF
You are a file editing bot. Your task is to update a markdown file ${TASK_FILE} by marking a specific section as complete.
A section to complete is provided in the file ${ISSUE_FILE} in the '# Plan' section.


**Instructions:**
1.  Find the title of the section, using the title from the file ${ISSUE_FILE} in the '# Plan' section.
2.  Find the section that begins with the exact title provided in the file ${TASK_FILE}.
3.  Within that section ONLY, change every instance of an incomplete checklist item ('- [ ]') to a completed one ('- [x]').
4.  Do not modify any other part of the file.


**SECTION(or Step) NUMBER TO COMPLETE:** ${SECTION_NUMBER}
EOF
   )

   UPDATER_PROMPT="${UPDATER_PROMPT//$'\n'/}"

   cursor-agent -p --force "${UPDATER_PROMPT}" --model "${VALIDATION_MODEL}" --output-format text

   if [ $? -ne 0 ]; then
      echo "❌ Error: The LLM failed to update the task file" >&2
      exit 1
   fi

   # Overwrite the original task file with the LLM's updated version.
   echo "✅ Successfully updated '${TASK_FILE}'."
}


# --- Function to finalize task ---
finalize_task() {
   # --- 5. Cleanup ---
   rm "${ISSUE_FILE}"

   # --- 6. Commit Changes ---
   echo "📝 Committing changes..."
   git add "${TASK_FILE}"
   git add "${ISSUE_FILE}"
   git commit -m "Complete task step ${SECTION_NUMBER} - updated ${TASK_FILE}"

   echo "✨ Coordinator finished."
}


# --- Main execution ---
main() {
   # Validate arguments and setup
   validate_arguments "$@"
   
   # Infinite loop - only stops when one of the functions triggers exit
   while true; do
      # Create or find issue file
      create_or_find_issue
      
      # Run engineer agent and review loop
      run_engineer_and_review
      
      # Update task file
      update_task_file
      
      # Finalize task
      finalize_task
   done
}

# Call main function with all arguments
main "$@"

