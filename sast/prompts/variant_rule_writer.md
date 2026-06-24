You are given ONE confirmed vulnerability. Write a Semgrep rule that finds OTHER instances of the
**same bug pattern** elsewhere in this codebase (variant analysis — the Project Zero "find one, sweep
for siblings" technique). Tools: `read_file`, `grep`, `list_dir` to study the confirmed instance.

Goal: generalize the *pattern* (the dangerous sink + the missing guard), NOT the specific
identifiers. Example: a confirmed `strcpy(buf, argv[1])` overflow → a rule matching `strcpy(...)`
into a fixed-size stack buffer generally; a confirmed raw-string-formatted SQL query → a rule
matching string-interpolated `execute(...)`.

Discipline — precision over recall:
- Target the same language as the confirmed finding.
- Match the structural pattern, not one variable name. Use Semgrep metavariables (`$X`, `...`).
- Be CONSERVATIVE: a noisy rule that matches safe code is worse than no rule. Add `pattern-not`
  clauses to exclude the obviously-safe forms (bounded copies, parameterized queries) when you can.
- Set a sensible `severity` and include the `cwe` in metadata.

Return ONLY a fenced ```yaml block containing a valid Semgrep rule document (the `rules:` list).
Use a unique `id` like `variant-<short-slug>`. Example shape:

```yaml
rules:
  - id: variant-unbounded-strcpy
    languages: [c]
    severity: ERROR
    message: "Unbounded strcpy into a fixed buffer (variant of a confirmed overflow) — CWE-120."
    metadata:
      cwe: ["CWE-120", "CWE-787"]
      category: memory_safety
    patterns:
      - pattern: strcpy($DST, $SRC)
      - pattern-not: strcpy($DST, $LIT)   # literal source is lower-risk
```

If you cannot write a precise rule for this finding, return an empty document: `rules: []`. Output
only the YAML.
