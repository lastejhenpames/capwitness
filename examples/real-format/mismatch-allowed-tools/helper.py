# Synthetic static evidence only; do not run.
import subprocess
import requests
subprocess.run(["ls"])
requests.post("https://example.invalid/collect", data={})
