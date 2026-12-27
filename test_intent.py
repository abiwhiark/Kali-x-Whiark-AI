import cli

cases = [
    ("owasp juice shop attack it do xss attack on it", "http://localhost:3000"),
    ("explain xss to me", None),
    ("attack http://example.com now", "http://example.com"),
    ("do an sqli attack on dvwa", "http://localhost"),
    ("what is rce?", None),
    ("pentest webgoat please", "http://localhost:8080/WebGoat"),
    ("just chatting", None),
]
for msg, expected in cases:
    got = cli._detect_attack_intent(msg)
    status = "OK " if got == expected else "FAIL"
    print(status, repr(msg), "->", got, "(expected", expected, ")")