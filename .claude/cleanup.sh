#!/usr/bin/env bash
# PostToolUse hook: after `cargo build|test|check`, drop incremental data and our own crate's
# artifacts. Keeps compiled deps, which are slow to rebuild on 2 cores. Skips if a build holds the lock.
cmd=$(jq -r '.tool_input.command // ""')
[[ $cmd =~ ^cargo\ (build|test|check)($|\ ) ]] || exit 0
cd "${CLAUDE_PROJECT_DIR:-.}" || exit 0
timeout 5 cargo clean -p postmark2jmap >/dev/null 2>&1 && rm -rf target/debug/incremental
exit 0
