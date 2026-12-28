# dsh-cred-guard

Credential truth-value comparison gate for [DSH](https://github.com/deepseek-ai/dsh) agents.

## What it does

Detects credential leaks in your workspace by comparing **resolved credential values** against file content using literal string matching. Unlike pattern-based scanners (which look for prefixes like `sk-`, `ghp_`, `AKIA`), this tool catches **prefix-less random strings** that pattern scanners structurally cannot detect.

**Privacy guarantee**: output reports only file location + REF name. Credential values are **never** echoed in tool results, logs, or error messages.

## Install

### From source (currently available)

```bash
dsh plugin --profile web add git+https://github.com/dearbld/dsh-cred-guard.git
```

The spec is the GitHub repository address. DSH runs pnpm in the profile directory to fetch the package from git and checks the package's bundle declaration.

### From npm (not yet published)

```bash
dsh plugin --profile web add dsh-cred-guard
```

This package is not on npm yet; use the source install above. The command will work once the package is published to the npm registry.

## Configuration

### refs.json

Define which credential references to scan for, organized in tiers:

```json
{
  "tiers": {
    "A": ["MY_API_KEY", "MY_SECRET_TOKEN"],
    "B": ["MY_WEBHOOK_URL"],
    "C": ["MY_PUBLIC_ENDPOINT"]
  }
}
```

| Tier | Meaning |
|------|---------|
| A | High-sensitivity: any hit is a potential leak (reported as FAIL) |
| B | Medium-sensitivity: advisory warning only (reported as WARN) |
| C | Excluded from scanning (public/non-sensitive) |

REF names must match entries in your DSH credential store (`ctx.credentials.resolve`).

### Plugin config

| Key | Default | Effect |
|-----|---------|--------|
| `workspace` | `~/workspace` | Root directory to scan |
| `dbPath` | `~/.dsh/memory.sqlite3` | Memory database path (optional scan target) |
| `dshHome` | `~/.dsh` | DSH home directory |

## Tool: `cred_guard_scan`

| Mode | Effect |
|------|--------|
| `sweep` | Full workspace scan (serial per-file, size-capped at 50MB) |
| `file` | Scan specific paths (`paths: ["/path/to/file"]`) |
| `selftest` | Verify credential resolution works for all configured REFs |

### Example output

```
cred-guard sweep done: 142 files + 0 entries · hits 1 · WARN 0 · unresolved 0 · 2.3s
FAIL(credential) ./config/settings.yaml:17 〈MY_API_KEY · tier A〉
```

## How it works

1. Resolves each REF via `ctx.credentials.resolve(REF)` (per-operation, fresh value)
2. Walks the workspace directory tree (skips node_modules, .git, binary files)
3. For each text file, checks every line for literal `includes()` match against resolved values
4. Reports matches with file path, line number, and REF name — **never the value itself**
5. Unresolved REFs (resolve failure) are reported explicitly (not silently skipped)

## Safety

- **Zero value leakage**: values exist only in local variables during comparison; never in output
- **No credential file reading**: uses the DSH credentials API, never reads store files directly
- **Literal matching only**: no RegExp constructed from values (prevents ReDoS)
- **Fail-open**: scan errors are caught and reported, never crash the agent
- **Serial I/O**: one file at a time (peak memory = largest single file)
- **Size cap**: files >50MB skipped and counted (not silently ignored)

## License

MIT