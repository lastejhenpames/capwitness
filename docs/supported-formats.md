# Supported declaration formats

CapWitness reads declarations as text only. Nothing is executed,
imported, installed, or fetched. A declaration is intent, not a
security control, and environment variable **values are never recorded**
(names only).

## MCP `server.json`

Registry-style manifests and `mcpServers` config style:

- `packages[]` (`registryType`, `identifier`, `transport.type`) —
  declared + manifest-evidenced `package_install` and `shell_execution`
  (the host fetches and launches the package).
- `packages[].environmentVariables[]` / top-level
  `environmentVariables` — declared + manifest-evidenced
  `environment_access`; only variable names are recorded.
- `remotes[]` (`type`, `url`) — declared + manifest-evidenced
  `network_access`; only the remote host is recorded.
- `mcpServers.<name>.command` — `shell_execution`, plus
  `package_install` for launcher commands (`npx`, `uvx`, `pipx`, ...).
- `mcpServers.<name>.env` — `environment_access`, names only.
- `mcpServers.<name>.url` — `network_access`, host only.

Manifest findings use non-sensitive evidence labels, never the raw manifest
line, so a one-line `server.json` cannot leak env values into a report.

## `allowed-tools`

In `SKILL.md` frontmatter (inline `Read, Grep, Bash(git status:*)` or
block list) and in skill manifests (`allowed-tools`, `allowed_tools`,
`allowedTools`, `tools`). Known tool names map to capabilities
(`Read`/`Grep`/`Glob` -> `read_files`, `Write`/`Edit` -> `file_write`,
`Bash` -> `shell_execution`, `WebFetch`/`WebSearch` ->
`network_access`, ...). Unknown tools are listed as `unmapped_tools`,
never guessed.

## Machine-readable skill manifests

`skill.json`, `skill.yaml`/`skill.yml`, `manifest.json`,
`capwitness.json`:

- `capabilities` / `permissions` as a list (`["read_files"]`), an
  object (`{"read_files": {"paths": ["./src/**"]}}`), or a boolean map
  (`{"network": true, "shell": false}`); common aliases are normalized.
- `allowed-tools` / `allowedTools` / `tools` as above.
- `host_permissions` implies `network_access`.

Declarations are discovered recursively, so nested `skills/<name>/`
folders in a repo are found; declarations in docs/tests/workflows/
lockfiles are ignored.

## File categories

Every file is classified and findings keep their category:

| Category | Examples | Role |
| --- | --- | --- |
| source | code, `SKILL.md` body | primary |
| manifest | `server.json`, `package.json` | primary |
| config | other JSON/YAML/TOML | primary |
| generated | `generated/`, `dist/`, `*.min.js` | primary |
| other | remaining text | primary |
| docs | `README.md`, `docs/` | secondary |
| tests | `tests/`, `test_*.py`, `*.test.js` | secondary |
| workflows | `.github/workflows/` | secondary |
| lockfiles | `package-lock.json`, `uv.lock` | listed, never scanned |

Primary evidence drives the verdict. Secondary evidence is reported
separately and does not alone trigger `REVIEW_REQUIRED`, so a curl
example in a README or `pip install` in CI does not inflate a skill's
capability counts. Lockfiles are hashed and listed, never
evidence-scanned. Vendor/VCS/cache trees (`node_modules`, `.venv`,
`.git`) are excluded and listed.

Synthetic examples in these formats: `examples/real-format/`
(hand-authored, labeled synthetic; not real project scans).
