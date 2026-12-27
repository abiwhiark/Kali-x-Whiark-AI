import io
lines = io.open("backend/services/exploiter.py", encoding="utf-8", newline="").read().splitlines()
lines = [ln for ln in lines if ln.strip() != "PYEOF"]
io.open("backend/services/exploiter.py", "w", encoding="utf-8", newline="").write("\n".join(lines) + "\n")
print("cleaned", len(lines), "lines")