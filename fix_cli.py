import io
lines = io.open("cli.py", encoding="utf-8", newline="").read().split("\r\n")
for i, ln in enumerate(lines):
    if ln.strip() == "Prieto":
        lines[i] = '            opts["exploit"] = True'
        lines.insert(i + 1, '        elif token == "--no-tools":')
        break
io.open("cli.py", "w", encoding="utf-8", newline="").write("\r\n".join(lines))
print("fixed")