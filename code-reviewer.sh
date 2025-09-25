#!/usr/bin/env bash
# A script to automate code review using cursor-agent.
# It now accepts the path to the issue file and the model name as arguments.


# --- File names ---
REVIEW_OUTPUT_FILE="review_output.tmp"


# --- Script robust-making settings ---
# Exit immediately if a command exits with a non-zero status.
set -e
# Treat unset variables as an error when substituting.
set -u
# Pipes fail if any command in the pipe fails.
set -o pipefail


# --- Global variables for arguments ---
ISSUE_FILE=""
MODEL="sonnet-4.5" # Default model
EVALUATION_ENABLED=false
INTERACTIVE_MODE=false


# --- Functions ---

# Function to set up sed in-place editing with GNU/BSD compatibility
setup_sed_inplace() {
   if sed --version >/dev/null 2>&1; then
     # GNU sed
     SED_INPLACE=(-i)
   else
     # BSD sed (macOS)
     SED_INPLACE=(-i '')
   fi
}

# Function to print usage information
usage() {
   echo "Usage: $0 --issue <path> [--evaluate] [--model <name>] [-i|--interactive]"
   echo
   echo "  This script performs an automated code review on staged git changes."
   echo
   echo "  Arguments:"
   echo "    --issue <path>             (Required) The path to the issue markdown file."
   echo "    --evaluate                 (Optional) Enables a detailed quality assessment."
   echo "    --model <name>             (Optional) Specifies the AI model to use (default: 'sonnet-4.5')."
   echo "    -i, --interactive          (Optional) Run in interactive mode (no timeout, TTY mode)."
   echo "    -h, --help                 Show this help message."
   exit 1
}


# Function to check for required dependencies and files
pre_flight_checks() {
   if ! command -v cursor-agent &> /dev/null; then
       echo "❌ Error: 'cursor-agent' command not found."
       exit 1
   fi
   if [ ! -f "$ISSUE_FILE" ]; then
       echo "❌ Error: Issue file not found at '$ISSUE_FILE'."
       exit 1
   fi
}


# Constructs the main prompt for the AI model
construct_prompt() {
   local changed_files evaluation_prompt recent_files


   # Get ALL the changed files since the last commit (working changes vs HEAD)
   changed_files=$(git diff HEAD --name-only)

   # Get files modified in the last 10 commits (deduplicated)
   # This helps the reviewer verify if required changes were already implemented recently
   recent_files=$(git log --name-only --pretty=format: -n 10 | grep -v '^$' | sort -u)


   if [ "$EVALUATION_ENABLED" = true ]; then
       evaluation_prompt=$(cat <<'EVAL_PROMPT'
After your summary, you MUST provide a machine-readable assessment in a block titled '[ASSESSMENT]'.
Evaluate the implementation based on the following criteria using the specified scale:
- Scale: [1-Everything Good, 2-Some Minor issues, 3-Many minor issues, 4-Something is missing/should be fixed, 5-Some serious issues]
- Criteria:
 1. Code quality and readability
 2. Potential bugs or issues
 3. Security considerations
 4. Best practices compliance
 5. Task completeness: all the requirements from the issue file are implemented
 6. File scope: the changes are within the scope of the issue file
 7. Conciseness: assess if the new code is overly verbose or complex.


The format MUST be exactly as follows, with no extra text:
[ASSESSMENT]
Code quality and readability: <score>
Potential bugs or issues: <score>
Security considerations: <score>
Best practices compliance: <score>
Task completeness: <score>
File scope: <score>
Conciseness: <score>


- If you assign a score of 4 to any criteria, provide a bulleted list of missing items or required fixes under a '[MISSING_ITEMS]' block. Every item must be a checklist item, starting with a '- [ ]'.
EVAL_PROMPT
)
   fi


   FULL_PROMPT=$(cat <<EOF
You are a very precise and picky expert senior software engineer acting as a meticulous code reviewer. Your task is to review the code changes in the files provided.

**CRITICAL OUTPUT REQUIREMENT:** You MUST write your complete review output to the file: ${REVIEW_OUTPUT_FILE}
This file will be processed by the script, so follow the exact format requirements below.

**Primary Goal:** Verify that the implementation correctly and concisely fulfills the requirements outlined in the '# Plan' section of the ISSUE file.

**Review Context:**
Read the following file for full context. It contains the overall task, plan, and implementation summary:
- **Task Context:** \`${ISSUE_FILE}\`
---
## Current working changes (diff vs HEAD)
These files have uncommitted changes compared to HEAD. Analyze them:
${changed_files}
---
## Files modified in the last 10 commits
If relevant files are not in the current working changes, additionally consider these recently modified files:
${recent_files}
---

**Your Instructions:**

1.  **Analyze the Changes:** Carefully read the current working changes and, if needed, the recently modified files to identify where the implementation exists.
2.  **Verify the Plan:** Using the context from \`${ISSUE_FILE}\`, ensure every step listed in the '# Plan' section is implemented in the repository.
3.  **Check for Conciseness:** Assess if the new code is overly verbose or complex.
4.  **Provide a Review Summary:** Write a brief, actionable summary of your findings in a block titled '[REVIEW_SUMMARY]'.
5.  **Check for File Scope:** Assess if the changes are within the scope of the issue file.
6.  **Check for potential bugs or issues:** Assess if the changes contain any potential bugs or issues.
7.  **Check for security considerations:** Assess if the changes contain any security considerations.
8.  **Check for best practices compliance:** Assess if the changes comply with best practices.
9.  **Check for task completeness (repo-wide):** If a required change is not present in the current working changes, check whether it was already implemented in the repository (especially among the files modified in the last 10 commits). Do not flag an item as missing if it is already implemented anywhere in the repository.
10. **Check for file scope:** Assess if the changes are within the scope of the issue file.
11. **Review completion:** You must respond with 'Review completed.' when you have completed the review.

**MANDATORY OUTPUT FORMAT:**
Your output to ${REVIEW_OUTPUT_FILE} MUST include these exact sections in this order:

1. [REVIEW_SUMMARY] - Your review summary
2. [ASSESSMENT] - The assessment scores (if evaluation is enabled)
3. [MISSING_ITEMS] - Missing items list (if score 4 is given)

${evaluation_prompt:-}

**FINAL STEP:** After completing your analysis, write the complete output to ${REVIEW_OUTPUT_FILE} and confirm completion.
EOF
)
   echo "$FULL_PROMPT"
}




# Handles the successful review outcome
handle_success() {
   local commit_title commit_body
   echo "✅ Review Passed. All scores are 3 or lower."
   commit_title=$(sed -n '/^# Task$/,/^#/p' "$ISSUE_FILE" | sed '1d;$d' | grep -v '^$' | head -n1 | xargs)
   commit_body=$(sed -n '/^## Summary$/,/^##/p' "$ISSUE_FILE" | sed '1d;$d')

   rm "$REVIEW_OUTPUT_FILE"
   echo "✍️ Committing changes with message: 'feat: ${commit_title}'"
   git add . > /dev/null
   git commit -m "feat: ${commit_title}" -m "${commit_body}"


   echo "🎉 Successfully completed and committed."
   exit 0
}


# Handles the "missing items" outcome (score of 4)
handle_missing_items() {
   echo "⚠️ Review requires fixes (Score 4 detected)."
   local missing_items
   missing_items=$(sed -n '/\[MISSING_ITEMS\]/,$p' "$REVIEW_OUTPUT_FILE" | sed '1d')


   if [ -z "$missing_items" ]; then
       echo "❌ Error: Score 4 was given, but no [MISSING_ITEMS] block was found in the review."
       exit 1
   fi


   echo "📝 Adding missing items to the '# Plan' section in ${ISSUE_FILE}..."
   
   # Find the line number where the Plan section ends (before the next # section)
   local plan_end_line=$(awk '/^# Plan/ { found=1; next } found && /^#/ && !/^# Plan/ { print NR-1; exit }' "$ISSUE_FILE")
   
   # If we didn't find the end, append at the end of file
   if [ -z "$plan_end_line" ]; then
       plan_end_line=$(wc -l < "$ISSUE_FILE")
   fi
   
   # Use sed with GNU/BSD compatibility hack
   setup_sed_inplace
   
   # Write missing items to a temporary file to avoid sed newline issues
   local temp_items_file=$(mktemp)
   echo "" > "$temp_items_file"
   echo "$missing_items" >> "$temp_items_file"
   
   # Insert the missing items after the Plan section using sed
   sed "${SED_INPLACE[@]}" "${plan_end_line}r $temp_items_file" "$ISSUE_FILE"
   
   # Clean up
   rm -f "$temp_items_file"

   rm "$REVIEW_OUTPUT_FILE"
   echo "✍️ Committing updated ${ISSUE_FILE} with required fixes..."
   git add "$ISSUE_FILE"
   git commit -m "chore: Update issue with code review feedback"


   echo "➡️ Please address the feedback in ${ISSUE_FILE} and resubmit. Exiting with code 1."
   exit 1
}






# --- Main Execution ---
main() {
   # Parse arguments
   while [[ "$#" -gt 0 ]]; do
       if [[ "$1" == "--evaluate" ]]; then
           EVALUATION_ENABLED=true
           shift
       elif [[ "$1" == "--issue" ]]; then
           ISSUE_FILE="$2"
           shift 2
       elif [[ "$1" == "--model" ]]; then
           MODEL="$2"
           shift 2
       elif [[ "$1" == "-i" || "$1" == "--interactive" ]]; then
           INTERACTIVE_MODE=true
           shift
       elif [[ "$1" == "-h" || "$1" == "--help" ]]; then
           usage
       else
           echo "Unknown parameter passed: $1"
           usage
       fi
   done


   # Validate required arguments
   if [[ -z "$ISSUE_FILE" ]]; then
       echo "❌ Error: Missing required argument: --issue <path>"
       usage
   fi


   pre_flight_checks


   echo "🤖 Constructing prompt for AI code review..."
   FULL_PROMPT=$(construct_prompt)
   FULL_PROMPT="${FULL_PROMPT//$'\n'/}"


   if [[ "$INTERACTIVE_MODE" == "true" ]]; then
      echo "🚀 Starting cursor-agent in interactive mode with model '${MODEL}'..." >&2
      # Ensure the child sees the real terminal
      exec </dev/tty >/dev/tty 2>&1
      cursor-agent "${FULL_PROMPT}" --model "${MODEL}"
   else
      echo "🚀 Sending request to cursor-agent (Model: ${MODEL})... Please wait."
      cursor-agent -p --force "${FULL_PROMPT}" --model "${MODEL}" --output-format text
   fi


   if [ $? -eq 0 ]; then
       # Check if the AI created the output file
       if [ ! -f "$REVIEW_OUTPUT_FILE" ]; then
           echo "❌ Error: AI did not create the required output file: ${REVIEW_OUTPUT_FILE}" >&2
           exit 1
       fi
       
       echo "📊 Review received. Analyzing assessment..."
       local review_summary
       review_summary=$(sed -n '/\[REVIEW_SUMMARY\]/,/\[/p' "$REVIEW_OUTPUT_FILE" | sed '1d;$d')


       if [ "$EVALUATION_ENABLED" = false ]; then
           echo "--- Review Summary ---"
           echo "${review_summary}"
           echo "----------------------"
           rm "$REVIEW_OUTPUT_FILE"
           exit 0
       fi


       local max_score=0
       if grep -q "\[ASSESSMENT\]" "$REVIEW_OUTPUT_FILE"; then
           max_score=$(grep -o ':[[:space:]]*[1-5]' "$REVIEW_OUTPUT_FILE" | sed 's/:[[:space:]]*//' | sort -nr | head -n1)
       else
           echo "❌ Error: The [ASSESSMENT] block is missing from the AI's output."
           echo -e "\n\n--- AI REVIEW FAILED (Missing Assessment) ---\n\n" >> "$ISSUE_FILE"
           cat "$REVIEW_OUTPUT_FILE" >> "$ISSUE_FILE"
           rm "$REVIEW_OUTPUT_FILE"
           exit 1
       fi
      
       echo "📈 Assessment complete. Max score found: ${max_score}"
      
       # Print REVIEW_SUMMARY and ASSESSMENT to screen instead of writing to file
       echo "--- REVIEW SUMMARY ---"
       echo "${review_summary}"
       echo "----------------------"
       echo "--- ASSESSMENT ---"
       sed -n '/\[ASSESSMENT\]/,$p' "$REVIEW_OUTPUT_FILE"
       echo "------------------"
      
       if [[ $max_score -le 3 ]]; then
           handle_success
       elif [[ $max_score -eq 4 ]]; then
           handle_missing_items
       elif [[ $max_score -eq 5 ]]; then
           echo "🚨 CRITICAL: Serious issues found (Score 5 detected)."
           handle_missing_items
       else
           echo "❌ Error: Invalid score '${max_score}' detected."
           exit 1
       fi
      
       rm "$REVIEW_OUTPUT_FILE"
   else
       echo "❌ Error: 'cursor-agent' command failed. The AI model may be unavailable or an API error occurred."
       exit 3
   fi
}


main "$@"



