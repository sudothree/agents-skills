# Condition-Based Waiting

## Overview

Flaky tests often guess at timing with arbitrary delays. This creates race conditions where tests pass on fast machines but fail under load or in CI.

**Core principle:** Wait for the actual condition you care about, not a guess about how long it takes.

## When to Use

```dot
digraph when_to_use {
    "Test uses time.Sleep?" [shape=diamond];
    "Testing timing behavior?" [shape=diamond];
    "Document WHY timeout needed" [shape=box];
    "Use condition-based waiting" [shape=box];

    "Test uses time.Sleep?" -> "Testing timing behavior?" [label="yes"];
    "Testing timing behavior?" -> "Document WHY timeout needed" [label="yes"];
    "Testing timing behavior?" -> "Use condition-based waiting" [label="no"];
}
```

**Use when:**
- Tests have arbitrary delays (`time.Sleep`)
- Tests are flaky (pass sometimes, fail under load)
- Tests timeout when run in parallel
- Waiting for async operations to complete

**Don't use when:**
- Testing actual timing behavior (debounce, throttle intervals)
- Always document WHY if using arbitrary timeout

## Core Pattern

```go
// ❌ BEFORE: Guessing at timing
time.Sleep(50 * time.Millisecond)
result := getResult()
if result == nil {
	t.Fatal("result is nil")
}

// ✅ AFTER: Waiting for condition
result := waitFor(t, func() (*Result, bool) {
	r := getResult()
	return r, r != nil
}, "result", 5*time.Second)
if result == nil {
	t.Fatal("result is nil")
}
```

## Quick Patterns

| Scenario | Pattern |
|----------|---------|
| Wait for event | `waitFor(t, func() (*Event, bool) { return findEvent(events, EventDone) }, "done event", timeout)` |
| Wait for state | `waitFor(t, func() (State, bool) { s := machine.State(); return s, s == StateReady }, "ready", timeout)` |
| Wait for count | `waitFor(t, func() (int, bool) { n := len(items); return n, n >= 5 }, "5 items", timeout)` |
| Wait for file | `waitFor(t, func() (string, bool) { _, err := os.Stat(path); return path, err == nil }, path, timeout)` |
| Complex condition | `waitFor(t, func() (*Obj, bool) { return obj, obj.Ready && obj.Value > 10 }, "ready obj", timeout)` |

## Implementation

Generic polling function:
```go
func waitFor[T any](t *testing.T, condition func() (T, bool), description string, timeout time.Duration) T {
	t.Helper()
	deadline := time.Now().Add(timeout)

	for {
		if result, ok := condition(); ok {
			return result
		}

		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s after %s", description, timeout)
		}

		time.Sleep(10 * time.Millisecond) // Poll every 10ms
	}
}
```

See `condition-based-waiting-example.go` in this directory for complete implementation with domain-specific helpers (`waitForEvent`, `waitForEventCount`, `waitForEventMatch`) from actual debugging session.

## Common Mistakes

**❌ Polling too fast:** `time.Sleep(time.Millisecond)` - wastes CPU
**✅ Fix:** Poll every 10ms

**❌ No timeout:** Loop forever if condition never met
**✅ Fix:** Always include timeout with clear error

**❌ Stale data:** Cache state before loop
**✅ Fix:** Call getter inside loop for fresh data

## When Arbitrary Timeout IS Correct

```go
// Tool ticks every 100ms - need 2 ticks to verify partial output
waitForEvent(t, manager, EventToolStarted) // First: wait for condition
time.Sleep(200 * time.Millisecond)         // Then: wait for timed behavior
// 200ms = 2 ticks at 100ms intervals - documented and justified
```

**Requirements:**
1. First wait for triggering condition
2. Based on known timing (not guessing)
3. Comment explaining WHY

## Real-World Impact

From debugging session (2025-10-03):
- Fixed 15 flaky tests across 3 files
- Pass rate: 60% → 100%
- Execution time: 40% faster
- No more race conditions
