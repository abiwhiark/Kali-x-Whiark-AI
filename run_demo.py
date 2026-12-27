import subprocess, sys
p = subprocess.run(
    [sys.executable, "cli.py"],
    input=b"attack http://127.0.0.1:8099 --no-tools --no-cve\nexit\n",
    capture_output=True, timeout=240,
)
open("demo_out.txt", "w", encoding="utf-8", errors="replace").write(
    p.stdout.decode("utf-8", "replace") + "\n--- STDERR ---\n" + p.stderr.decode("utf-8", "replace")
)
print("wrote demo_out.txt")