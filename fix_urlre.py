import io
lines = io.open("cli.py", encoding="utf-8", newline="").read().splitlines()
for i, ln in enumerate(lines):
    if ln.startswith("_URL_RE"):
        lines[i] = "_URL_RE = re.compile(r'https?://[^\\s\"\\']+|(?:[a-z0-9-]+\\.)+[a-z]{2,}(?::\\d+)?(?:/\\S*)?', re.I)"
        print("fixed line", i + 1)
io.open("cli.py", "w", encoding="utf-8", newline="").write("\r\n".join(lines) + "\r\n")
print("done")