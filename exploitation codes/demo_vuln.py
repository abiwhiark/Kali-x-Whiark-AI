"""Tiny intentionally-vulnerable site for a live exploit demo."""
import sqlite3, subprocess, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users(id INTEGER, username TEXT, password TEXT)")
DB.executemany("INSERT INTO users VALUES (?,?,?)", [(1, "alice", "s3cret"), (2, "admin", "hunter2")])
DB.commit()

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        p = urlparse(self.path); q = parse_qs(p.query)
        if p.path == "/user":
            uid = q.get("id", ["1"])[0]
            try:
                rows = DB.execute(f"SELECT * FROM users WHERE id={uid}").fetchall()
                out = "<h1>User</h1>" + "".join(f"<p>{r[0]} {r[1]} {r[2]}</p>" for r in rows)
            except Exception as e:
                out = f"<p>Error: {e} (MySQL server version 8.0.36)</p>"
            self._send(out)
        elif p.path == "/search":
            self._send(f"<h1>Results</h1><p>You searched for: {q.get('q', [''])[0]}</p>")
        elif p.path == "/file":
            f = q.get("f", ["index.html"])[0]
            try:
                with open(f, errors="ignore") as fh: data = fh.read()
            except Exception as e: data = str(e)
            self._send(f"<pre>{data[:2000]}</pre>")
        elif p.path == "/ping":
            cmd = q.get("c", ["echo hi"])[0]
            out = subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout
            self._send(f"<pre>{out}</pre>")
        else:
            self._send('<a href="/user?id=1">user</a> <a href="/search?q=x">search</a> <a href="/file?f=index.html">file</a> <a href="/ping?c=echo hi">ping</a>')
    def _send(self, body):
        b = body.encode()
        self.send_response(200); self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8099), H).serve_forever()