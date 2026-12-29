# Real-format examples (synthetic)

These examples are **synthetic and hand-authored** in the shape of real
formats (MCP `server.json`, `allowed-tools` frontmatter, machine-readable
skill manifests). They are not scans of real projects and prove format
parsing only, not real-world coverage. Helper code is static evidence
only; do not run it.

- `benign-allowed-tools` — declares `Read, Grep`; only reads a file.
- `benign-skill-manifest` — `skill.json` capabilities object; only reads.
- `benign-skill-yaml` — `skill.yaml` capabilities + allowed-tools list.
- `benign-mcp-server` — `server.json` npm package + named env var;
  declared shell/install/env match manifest + source evidence.
- `dynamic-mcp-server` — remote `server.json`, but source dynamically
  imports and runs a variable command (undeclared shell + dynamic).
- `mismatch-allowed-tools` — declares `Read` only; helper runs shell
  and network calls.
- `whole-repo-categories` — source vs docs/tests/workflows/lockfile/
  generated separation in one tree.
