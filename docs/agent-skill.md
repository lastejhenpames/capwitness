# Agent skill wrapper: capwitness-before-install

CapWitness is a code tool, not an AI skill. The optional wrapper in
`skills/capwitness-before-install/SKILL.md` teaches an agent the
before-install ritual: pause, run `capwitness inspect --summary`,
show declared versus undeclared capabilities with file:line evidence,
state "This is not a safety certification.", and let the human
decide.

The wrapper adds no scanning logic and no judgment of its own. All
evidence comes from the CLI report. It must never relabel a verdict
as safe, trusted, approved, or malicious, and never present a score.
