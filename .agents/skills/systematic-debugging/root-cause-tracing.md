# Root Cause Tracing

## Overview

Bugs often manifest deep in the call stack (git init in wrong directory, file created in wrong location, database opened with wrong path). Your instinct is to fix where the error appears, but that's treating a symptom.

**Core principle:** Trace backward through the call chain until you find the original trigger, then fix at the source.

## When to Use

```dot
digraph when_to_use {
    "Bug appears deep in stack?" [shape=diamond];
    "Can trace backwards?" [shape=diamond];
    "Fix at symptom point" [shape=box];
    "Trace to original trigger" [shape=box];
    "BETTER: Also add defense-in-depth" [shape=box];

    "Bug appears deep in stack?" -> "Can trace backwards?" [label="yes"];
    "Can trace backwards?" -> "Trace to original trigger" [label="yes"];
    "Can trace backwards?" -> "Fix at symptom point" [label="no - dead end"];
    "Trace to original trigger" -> "BETTER: Also add defense-in-depth";
}
```

**Use when:**
- Error happens deep in execution (not at entry point)
- Stack trace shows long call chain
- Unclear where invalid data originated
- Need to find which test/code triggers the problem

## The Tracing Process

### 1. Observe the Symptom
```
Error: git init failed in /srv/apps/rakkume/internal/app/api_authentication
```

### 2. Find Immediate Cause
**What code directly causes this?**
```go
cmd := exec.Command("git", "init")
cmd.Dir = projectDir
```

### 3. Ask: What Called This?
```go
WorktreeManager.CreateSessionWorktree(projectDir, sessionID)
  // called by Session.InitializeWorkspace()
  // called by Session.Create()
  // called by test at Project.Create()
```

### 4. Keep Tracing Up
**What value was passed?**
- `projectDir = ""` (empty string!)
- Empty `cmd.Dir` makes the command run in the process working directory
- That's the source code directory!

### 5. Find Original Trigger
**Where did empty string come from?**
```go
ctx := setupCoreTest() // Returns &coreContext{TempDir: ""}
Project.Create("name", ctx.TempDir) // Accessed before t.Cleanup ran!
```

## Adding Stack Traces

When you can't trace manually, add instrumentation:

```go
// Before the problematic operation
func gitInit(t *testing.T, directory string) error {
	t.Logf("DEBUG git init: directory=%q cwd=%q env=%q\n%s",
		directory, mustGetwd(t), os.Getenv("GO_ENV"), debug.Stack())

	cmd := exec.Command("git", "init")
	cmd.Dir = directory
	return cmd.Run()
}
```

**Critical:** In tests use `t.Logf` (or `fmt.Fprintf(os.Stderr, ...)`), not the app logger - the logger may be suppressed.

**Run and capture:**
```bash
go test ./... 2>&1 | grep 'DEBUG git init'
```

**Analyze stack traces:**
- Look for test file names
- Find the line number triggering the call
- Identify the pattern (same test? same parameter?)

## Finding Which Test Causes Pollution

If something appears during tests but you don't know which test:

Use the bisection script `find-polluter.sh` in this directory:

```bash
./find-polluter.sh '.git' 'internal/**/*_test.go'
```

Runs tests one-by-one, stops at first polluter. See script for usage.

## Real Example: Empty projectDir

**Symptom:** `.git` created in the repo root (source code)

**Trace chain:**
1. `git init` runs in the process working directory ← empty `cmd.Dir`
2. WorktreeManager called with empty projectDir
3. Session.Create() passed empty string
4. Test accessed `ctx.TempDir` before `t.Cleanup` ran
5. setupCoreTest() returns `&coreContext{TempDir: ""}` initially

**Root cause:** Package-level initialization reading an empty value

**Fix:** Made TempDir a function that fails if accessed before setup

**Also added defense-in-depth:**
- Layer 1: Project.Create() validates directory
- Layer 2: WorkspaceManager validates not empty
- Layer 3: GO_ENV guard refuses git init outside tmpdir
- Layer 4: Stack trace logging before git init

## Key Principle

```dot
digraph principle {
    "Found immediate cause" [shape=ellipse];
    "Can trace one level up?" [shape=diamond];
    "Trace backwards" [shape=box];
    "Is this the source?" [shape=diamond];
    "Fix at source" [shape=box];
    "Add validation at each layer" [shape=box];
    "Bug impossible" [shape=doublecircle];
    "NEVER fix just the symptom" [shape=octagon, style=filled, fillcolor=red, fontcolor=white];

    "Found immediate cause" -> "Can trace one level up?";
    "Can trace one level up?" -> "Trace backwards" [label="yes"];
    "Can trace one level up?" -> "NEVER fix just the symptom" [label="no"];
    "Trace backwards" -> "Is this the source?";
    "Is this the source?" -> "Trace backwards" [label="no - keeps going"];
    "Is this the source?" -> "Fix at source" [label="yes"];
    "Fix at source" -> "Add validation at each layer";
    "Add validation at each layer" -> "Bug impossible";
}
```

**NEVER fix just where the error appears.** Trace back to find the original trigger.

## Stack Trace Tips

**In tests:** Use `t.Logf` (or `fmt.Fprintf(os.Stderr, ...)`) not the app logger - logger may be suppressed
**Before operation:** Log before the dangerous operation, not after it fails
**Include context:** Directory, working directory, environment variables, timestamps
**Capture stack:** `debug.Stack()` shows the complete call chain

## Real-World Impact

From debugging session (2025-10-03):
- Found root cause through 5-level trace
- Fixed at source (getter validation)
- Added 4 layers of defense
- 1847 tests passed, zero pollution
