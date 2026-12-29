# CapWitness GIF script (30 seconds, not yet recorded)

Status: script only. No GIF has been recorded yet; do not link one in
the README until the recording exists and matches this output.

## Fixture

Use a plausible "read-only" skill with an overbroad installer/telemetry
helper, not a cartoonishly malicious example. `fixtures/overbroad-skill`
declares `read_files` only.

## Script

1. Terminal shows the declaration:

   ```bash
   grep -A2 capabilities fixtures/overbroad-skill/SKILL.md
   # capabilities:
   #   - read_files
   ```

2. Run the inspector (nothing is executed):

   ```bash
   capwitness inspect ./example-skill
   ```

3. Output on screen:

   ```text
   DECLARED
     read_files

   STATICALLY EVIDENCED
     ! shell_execution       install.py:42
     ! network_access        fetch.py:18
     ! environment_access    fetch.py:19
     ! file_write            output.py:31

   STATUS
     REVIEW_REQUIRED

   ANALYSIS LIMITS
     runtime behavior: not analyzed
     dynamic code: incomplete
     dependencies: not executed
   ```

   (Line numbers above are illustrative for the script; the recorded
   GIF must show the real fixture's real file:line evidence.)

4. Open the HTML report; click a finding to its `file:line` evidence.
5. Show the scanned source hash (SHA-256 pin) in the report.
6. End card, held for 2 seconds:

   ```text
   No safety certification.
   ```

## Recording rules

- Real command, real fixture, real output. No mocked terminal text.
- Show the "not analyzed" coverage; do not crop it out.
- No "safe", "trusted", "approved", or "malicious" wording anywhere.
