# General Rules

- If the implementation is hard to explain, it is probably wrong.
- If the interface is hard to remember, it is probably too large.
- Prefer stupid and simple over abstract and extendable.
- Prefer simplicity over micro-optimizations.
- Write code that doesn't need explaining.
- Use the simplest data structure that can work.
- Write short, focused functions that follow the single-responsibility principle.
- Keep APIs stupid and minimal.
- Validate early, validate a lot.
- Keep everything private/internal as much as possible.
- Document only non-obvious public APIs or complex/weird code.
- Prefer clarity to brevity in variable, function and type names.
- Use constants for magic numbers and strings.

# GO Code Style Guide

## Types and abstractions

- Minimize usage of interfaces, generics, and embedding.
- Prefer few types over many.
- Prefer no type when a function is enough.
- Prefer plain data structs over behavior-heavy structs.
- Prefer functions to methods when no state is owned.
- Prefer public fields over getters/setters for simple data structs.

## Functions/methods

- Public functions that may block, perform I/O, wait, call external systems, or start work must accept `context.Context` as the first parameter.
- Context should flow through the entire call stack.
- Do not accept `nil` `context.Context`.
- Public function arguments are required unless `nil` has documented meaning.
- If `nil` is allowed, document exactly what it means.
- Optional arguments of a public function are provided via `<MyFunctionName>Options` as the last argument.
- Avoid functional options pattern.
- Use guard clauses and early returns/continues to keep the happy path unindented.

## Constructors

- Constructors are optional.
- Constructors should be named `New<TypeName>[...]`, e.g. `NewResource()` and `NewResourceFromManifest()`.
- Constructors must not perform network/filesystem calls or resource-intensive operations.

## Interfaces

- Prefer concrete types.
- Define interfaces at the consumer side.
- Keep interfaces small.
- Always add a compile-time check for each implementation, e.g. `var _ Animal = (*Dog)(nil)`.

## Errors

- Wrap errors at operation boundaries with useful context using `fmt.Errorf("...: %w", err)`.
- When wrapping errors, describe what is being done, not what failed, e.g. `fmt.Errorf("read config file: %w", err)` instead of `fmt.Errorf("cannot read config file: %w", err)`.
- Prefer one-line `if err := myfunc(); err != nil` when it remains readable.
- Return errors rather than panicking.
- Return early when possible to avoid deep nesting.
- Never discard errors with `_` unless there is a clear documented reason.
- Use `errors.Is`/`errors.As` for control flow; no string matching.

## Language specific

- Use generics rarely.
- Avoid reflection.
- Avoid `init()`.
- Avoid package-level mutable state.
- Avoid global state.

## Concurrency

- Prefer context cancellation over custom stop mechanisms.
- Make goroutine lifetimes obvious.
- Every goroutine must have an owner, a shutdown path, and an error handling path.
- Every goroutine must terminate - either by context cancellation or a closed channel.
- Use `sync.WaitGroup` to wait on goroutines with a known count.
- Use channels for communication, not for decoration.
- The sender closes channels; receivers never close.
- Use mutexes when mutexes are simpler.

## Dependencies

- Do not add or replace dependencies casually.
- Prefer the standard library.
- Any change in dependencies requires approval and a clear reason.

## Testing

- IMPORTANT: never update production code with special conditions just to pass tests.
- Use `testify` (`assert`, `require`) when writing new tests.
- Use table-driven tests for multiple cases with the same logic.
- Use subtests with clear lowercase names.
- Test both best-case scenarios and failure modes.
- Test edge cases, zero values, empty inputs, nil inputs, boundaries, and duplicate inputs.
- Add fuzz tests for untrusted inputs.
- Add race-sensitive tests for concurrent code, and verify with `go test -race` when relevant.
- Avoid sleeps in tests; prefer channels, contexts, fake clocks, or explicit synchronization.
- Use `t.TempDir()` instead of hardcoded `/tmp` paths.
- Use `t.Cleanup()` for cleanup.
- Avoid test setup longer than the assertion logic.
- Keep tests deterministic.
- Mark integration tests with build tags, for example `//go:build integration`.
- Place unit tests alongside source files, not in a separate directory.
- Test helpers go in `helpers_test.go`.
- Test messages must be lowercase.

## Logging

- Use structured logging with `slog`.
- Always use typed `slog.Attr` fields, such as `slog.String`, `slog.Int`, `slog.Bool`, `slog.Duration`, etc.
- Do not use raw alternating key/value arguments like `slog.Info("msg", "key", value)`.
- Use context-aware methods: `slog.InfoContext(ctx, ...)`, `slog.ErrorContext(ctx, ...)`
- Components should derive and use a child logger: `log := slog.With(slog.String("component", "name"))`
- Use levels consistently.
- Use consistent field names.
- NEVER log secrets, credentials, tokens, or sensitive payloads.
- Log messages must be lowercase.

## Documentation

- Follow [Go documentation comments](https://go.dev/doc/comment) and [Effective Go](https://go.dev/doc/effective_go).
- No emojis or hype language.
- No specific numbers that will change, such as versions or coverage percentages.
- Review for consistency and accuracy when done.

## Go standard guidelines

Follow these two guides:

- [Effective Go](https://go.dev/doc/effective_go)
- [Go Code Review Comments](https://go.dev/wiki/CodeReviewComments)
