from pathlib import Path
text = Path.home().joinpath('x.txt').read_text()
