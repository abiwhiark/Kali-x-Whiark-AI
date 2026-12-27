import io
text = io.open("backend/services/exploiter.py", encoding="utf-8", newline="").read()
text = text.replace("<<<'PYEOF'\r\n", "", 1).replace("<<<'PYEOF'\n", "", 1)
text = text.replace("\r\nPYEOF\r\n", "\r\n").replace("\nPYEOF\n", "\n").rstrip() + "\n"
io.open("backend/services/exploiter.py", "w", encoding="utf-8", newline="").write(text)
print("stripped")