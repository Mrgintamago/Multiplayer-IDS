#!/bin/bash
# session-start-context.sh
# Fires once at SessionStart. Reads context-log.md and gotchas.md and injects
# them as additionalContext so Claude has full project state every session.

CONTEXT_LOG="$CLAUDE_PROJECT_DIR/context-log.md"
GOTCHAS="$CLAUDE_PROJECT_DIR/gotchas.md"

content=""

if [ -f "$CONTEXT_LOG" ]; then
    content="$content
=== context-log.md (project state — read this before any work) ===
$(cat "$CONTEXT_LOG")"
fi

if [ -f "$GOTCHAS" ]; then
    content="$content

=== gotchas.md (recurring mistake rules — apply these now) ===
$(cat "$GOTCHAS")"
fi

[ -z "$content" ] && exit 0

python -c "
import json, sys
content = sys.stdin.read()
print(json.dumps({
    'hookSpecificOutput': {
        'hookEventName': 'SessionStart',
        'additionalContext': content
    }
}))
" <<< "$content"
