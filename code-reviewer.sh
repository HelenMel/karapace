#!/bin/bash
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
MODEL="gpt-4o" # Default model
EVALUATION_ENABLED=false


# --- Functions ---


# Function to print usage information
usage() {
   echo "Usage: $0 --issue <path> [--evaluate] [--model <name>]"
   echo
   echo "  This script performs an automated code review on staged git changes."
   echo
   echo "  Arguments:"
   echo "    --issue <path>             (Required) The path to the issue markdown file."
   echo "    --evaluate                 (Optional) Enables a detailed quality assessment."
   echo "    --model <name>             (Optional) Specifies the AI model to use (default: 'gpt-4o')."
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
   if [ -z "$(git diff --cached --name-only)" ]; then
       echo "🤔 Warning: No staged changes found to review. Exiting."
       exit 0
   fi
}


# Constructs the main prompt for the AI model
construct_prompt() {
   local changed_files evaluation_prompt


   changed_files=$(git diff --name-only --cached)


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


The format MUST be exactly as follows, with no extra text:
[ASSESSMENT]
Code quality and readability: <score>
Potential bugs or issues: <score>
Security considerations: <score>
Best practices compliance: <score>


- If you assign a score of 4 to any criteria, provide a bulleted list of missing items or required fixes under a '[MISSING_ITEMS]' block.
- If you assign a score of 5 to any criteria, describe the serious issues in detail under a '[SERIOUS_ISSUES]' block.
EVAL_PROMPT
   fi


   FULL_PROMPT=$(cat <<EOF
You are an expert senior software engineer acting as a meticulous code reviewer. Your task is to review the code changes in the files provided.


**Primary Goal:** Verify that the implementation correctly and concisely fulfills the requirements outlined in the '# Plan' section of the ISSUE file.


**Review Context:**
Read the following file for full context. It contains the overall task, plan, and implementation summary:
- **Task Context:** \`${ISSUE_FILE}\`
---
## Staged Files for Review
The following files have been changed and staged for this review. Please analyze the changes within them:
${changed_files}
---


**Your Instructions:**


1.  **Analyze the Changes:** Carefully read the listed files and identify the recent changes.
2.  **Verify the Plan:** Using the context from \`${ISSUE_FILE}\`, ensure every step listed in the '# Plan' section was implemented in the changes.
3.  **Check for Conciseness:** Assess if the new code is overly verbose or complex.
4.  **Provide a Review Summary:** Write a brief, actionable summary of your findings in a block titled '[REVIEW_SUMMARY]'.


${evaluation_prompt:-}
EOF
)
   echo "$FULL_PROMPT"
}




# Handles the successful review outcome
handle_success() {
   local commit_title
   echo "✅ Review Passed. All scores are 3 or lower."
   commit_title=$(grep -m 1 '^# Task' "$ISSUE_FILE" | sed 's/# Task//' | xargs)




   echo "✍️ Committing changes with message: 'feat: ${commit_title}'"
   git add . > /dev/null
   git commit -m "feat: ${commit_title}"


   echo "🎉 Successfully completed and committed."
   exit 0
}


# Handles the "missing items" outcome (score of 4)
handle_missing_items() {
   echo "⚠️ Review requires fixes (Score 4 detected)."
   local missing_items
   missing_items=$(sed -n '/\[MISSING_ITEMS\]/,/\[/p' "$REVIEW_OUTPUT_FILE" | sed '1d;$d')


   if [ -z "$missing_items" ]; then
       echo "❌ Error: Score 4 was given, but no [MISSING_ITEMS] block was found in the review."
       exit 1
   fi


   echo "📝 Appending required fixes to the '# Plan' section in ${ISSUE_FILE}..."
   {
       echo -e "\n---\n### Required Fixes from Code Review\n${missing_items}"
   } >> "$ISSUE_FILE"


   echo "✍️ Committing updated ${ISSUE_FILE} with required fixes..."
   git add "$ISSUE_FILE"
   git commit -m "chore: Update issue with code review feedback"


   echo "➡️ Please address the feedback in ${ISSUE_FILE} and resubmit. Exiting with code 1."
   exit 1
}


# Handles the "serious issues" outcome (score of 5)
handle_serious_issues() {
   echo "🚨 CRITICAL: Serious issues found (Score 5 detected)."
   local serious_issues
   serious_issues=$(sed -n '/\[SERIOUS_ISSUES\]/,/\[/p' "$REVIEW_OUTPUT_FILE" | sed '1d;$d')


   if [ -z "$serious_issues" ]; then
       echo "❌ Error: Score 5 was given, but no [SERIOUS_ISSUES] block was found in the review."
       exit 2
   fi


   echo "⏪ Reverting all staged and unstaged changes..."
   git restore --staged .
   git restore .


   echo "📝 Adding details about critical issues to the '# Task' section in ${ISSUE_FILE}..."
   sed -i "/^# Task/a \\
\\
**CRITICAL REVIEW FEEDBACK:** The following serious issues were found, and all changes have been reverted. These must be addressed before proceeding.\\
${serious_issues}\\
" "$ISSUE_FILE"


   echo "✍️ Committing updated ${ISSUE_FILE} to document the critical failure..."
   git add "$ISSUE_FILE"
   git commit -m "chore: Revert changes due to critical review failure"


   echo "➡️ All changes have been reverted. Please address the critical feedback in ${ISSUE_FILE}. Exiting with code 2."
   exit 2
}




# --- Main Execution ---
main() {
   # Parse arguments
   while [[ "$#" -gt 0 ]]; do
       case $1 in
           --evaluate) EVALUATION_ENABLED=true; shift ;;
           --issue) ISSUE_FILE="$2"; shift 2 ;;
           --model) MODEL="$2"; shift 2 ;;
           -h|--help) usage ;;
           *) echo "Unknown parameter passed: $1"; usage ;;
       esac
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


   echo "🚀 Sending request to cursor-agent (Model: ${MODEL})... Please wait."
   cursor-agent -p --force "${FULL_PROMPT}" --model "${MODEL}" --output-format text > "$REVIEW_OUTPUT_FILE"


   if [ $? -eq 0 ]; then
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
           max_score=$(grep -oP ':\s*\K[1-5]' "$REVIEW_OUTPUT_FILE" | sort -nr | head -n1)
       else
           echo "❌ Error: The [ASSESSMENT] block is missing from the AI's output."
           echo -e "\n\n--- AI REVIEW FAILED (Missing Assessment) ---\n\n" >> "$ISSUE_FILE"
           cat "$REVIEW_OUTPUT_FILE" >> "$ISSUE_FILE"
           rm "$REVIEW_OUTPUT_FILE"
           exit 1
       fi
      
       echo "📈 Assessment complete. Max score found: ${max_score}"
      
       {
           echo -e "\n---\n### AI Code Review Summary\n${review_summary}\n"
           sed -n '/\[ASSESSMENT\]/,$p' "$REVIEW_OUTPUT_FILE"
       } >> "$ISSUE_FILE"
      
       if [[ $max_score -le 3 ]]; then
           handle_success
       elif [[ $max_score -eq 4 ]]; then
           handle_missing_items
       elif [[ $max_score -eq 5 ]]; then
           handle_serious_issues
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



