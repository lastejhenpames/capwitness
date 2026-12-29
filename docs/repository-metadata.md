# Repository metadata spec (apply at publish time)

Nothing here is applied yet; this is the exact spec for the publish
session. No domain or registry availability is claimed.

## GitHub description

Agent skill and MCP capability scanner that never executes the tool: compare declared permissions with static evidence of shell, network, environment, and file access.

## Topics (13)

agent-skills, ai-agents, agent-security, mcp, model-context-protocol,
mcp-security, static-analysis, security-scanner,
supply-chain-security, developer-tools, cli, python, github-actions

Do not add prompt-injection or platform topics until backed by shipped
behavior.

## Social preview (1280x640)

- Left: wordmark `CapWitness`, hook "Before you install an agent
  skill, see what it can do."
- Right: two-column card, `DECLARED read_files` versus `EVIDENCED`
  shell / network / environment / install, with a `REVIEW_REQUIRED`
  pill across the seam. Shape glyphs (for example `!`) so colour is
  never the only signal.
- Footer boundary line: "Static evidence. This is not a safety
  certification."
- No shield or checkmark logo. No score, grade, or SAFE wording.
- Readability test: legible at 320x160 and in greyscale before use.
- Alt text states the result, for example: "CapWitness report: skill
  declares read_files only; shell, network, environment, and install
  statically evidenced; verdict REVIEW_REQUIRED."

## Release naming

- First alpha tag: `v0.1.0-alpha.1` (package version `0.1.0a1`).
- Action ref: the same tag first; a moving `v0` only after the alpha
  interface settles; `@v1` only after a freeze.
- Marketplace category: Security. Action description stays at or
  under 125 characters (currently 85).

## Labels (apply with the issue forms)

See `.github/labels.yml` for the label set (20 maximum, exact
`good first issue` and `help wanted` spelling).
