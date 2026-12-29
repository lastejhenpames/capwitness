# Seeded good first issues

Drafts to open at publish time, each scoped to about fifteen minutes
to an hour. Every fixture issue follows the paired-twin rule: same
shape, opposite expectation, authored ground truth in
`fixtures/cases/*/expected.json` shape.

1. Fixture: benign skill declaring `network_access` with one declared
   fetch call, plus its undeclared twin.
2. Fixture: `allowed-tools` block-list form with scoped
   `Bash(git status:*)`, plus an unscoped `Bash` twin.
3. Fixture: MCP `server.json` with `remotes[]` only, plus a
   `packages[]` twin.
4. Fixture: shell script using `curl` in docs versus in source
   (secondary versus primary evidence pair).
5. Fixture: dynamic import in JavaScript, plus a static import twin.
6. Docs: add a worked benign-verdict example to the README FAQ,
   showing the blind-spots section beside the clean verdict.
7. Docs: document every `capwitness explain` code in
   `docs/limitations.md` from the same `EXPLANATIONS` data.
8. CLI: `capwitness explain` with no code lists known codes grouped
   by verdict, capability, and warning.
9. Report: collapse repeated evidence lines for the same capability
   in the terminal summary when findings exceed the shown cap.
10. Examples: add a whole-repo example where only tests evidence
    shell execution, showing secondary evidence does not drive the
    verdict.
