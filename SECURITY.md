# Security

CapWitness is a static evidence tool, not a safety certification, trust
score, or malware detector. A report with no review flags means only
that supported static rules found none; unsupported and runtime
behavior may remain.

The scanner reads inspected files as text only. It does not execute,
import, or install scanned code and does not use the network.

To report a vulnerability in CapWitness itself (for example, a crafted
skill folder that makes the scanner execute code, leak environment
values into a report, or write outside the requested output path),
include the output of `capwitness --version` and contact the maintainer privately through the repository's security
advisory form once published. Please do not attach real secrets.
