# Repository Guidelines

All rules in this document are requirements, not suggestions. ALWAYS follow them.

## Highest-priority rule (MANDATORY)

- NEVER add comments unless they document a non-obvious public API or explain genuinely non-obvious logic.
- NEVER add comments that restate what the code does, repeat the field/function name, describe obvious error handling, or act as section separators. When in doubt, don't comment. Comments should describe WHY something was done, never WHAT was done.
- NEVER talk to the user or describe your changes through comments.
- NEVER silently delete comments.
- DO NOT use these Unicode arrows in docs and comments: →, use ASCII -> instead
- DO NOT use these delimiters anywhere in docs and comments: ──────────────────, just write comments as is:
  ```
    instead of this:
    // ── [W3] Detect partial record header ────────────────────────────────────

    do this:
    // [W3] Detect partial record header
  ```
- ALWAYS prefer ASCII in comments and docs, i.e. use - instead of —
- NEVER assume a library/framework is available or appropriate. Verify its established usage within the project.
- NEVER leave TODOs, stubs, or partial implementations.
- NEVER rename, move, or reformat unrelated code.
- ALWAYS start with the simplest possible solution. If it works, stop. Add complexity only when justified by a concrete, current requirement, NEVER for hypothetical future needs.
- ALWAYS mimic the style (formatting, naming), structure, typing, and architectural patterns of the existing code in the project.
- ALWAYS preserve existing behavior unless the requested change requires behavior to change.
- ALWAYS prefer small, targeted diffs over broad rewrites.
- ALWAYS verify; don't assume. Check the actual state before making changes.
- ALWAYS stay within the scope of what was asked. When asked to update a plan, only update the plan; don't change code. When asked to brainstorm/discuss, only discuss; don't write code. When asked to do X, do X and nothing else. NEVER make unsolicited changes.

## Go codestyle

- [CODESTYLE](./CODESTYLE-GO.md)
