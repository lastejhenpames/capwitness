---
name: capwitness-before-install
description: Before installing or running an agent skill or MCP tool, run CapWitness and show the declared-versus-evidenced capability report to the user.
allowed-tools: Bash(capwitness:*), Read
---

# CapWitness before install

Use this skill at the before-install pause: whenever the user is about
to install, enable, or run a third-party agent skill or MCP tool.

1. Do not install or run the tool yet.
2. Run `capwitness inspect <folder> --summary` (or
   `uvx capwitness@0.1.0a1 inspect <folder> --summary`). CapWitness
   reads files as static text; it never executes the tool.
3. Show the user, in plain words:
   - what the tool declared it can do;
   - each undeclared statically evidenced capability with its
     file:line evidence;
   - unresolved dynamic warnings;
   - what was not analyzed.
4. State the boundary exactly: "This is not a safety certification."
   Never call the tool safe, trusted, approved, or malicious, and
   never turn the verdict into a score.
5. Ask the user to decide: install, reject, or ask the author why an
   undeclared capability is needed. Do not decide for them.
6. If the verdict is
   `NO_REVIEW_FLAGS_FROM_SUPPORTED_STATIC_RULES`, still show the
   not-analyzed list before asking.
