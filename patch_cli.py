import io

path = "cli.py"
text = io.open(path, encoding="utf-8", newline="").read()

def rep(old, new):
    global text
    assert old in text, f"NOT FOUND: {old[:80]!r}"
    assert text.count(old) == 1, f"AMBIGUOUS ({text.count(old)}): {old[:80]!r}"
    text = text.replace(old, new)

# 1) opts default: exploitation on
rep('"use_tools": True, "scanners": None,\r\n    }',
    '"use_tools": True, "scanners": None, "exploit": True,\r\n    }')

# 2) --exploit / --no-exploit flags
rep('''        if token in ("deep", "--deep"):\r\n            deep = True\r\n        elif token == "--no-tools":''',
    '''        if token in ("deep", "--deep"):\r\n            deep = True\r\n        elif token == "--no-exploit":\r\n            opts["exploit"] = False\r\n        elif token == "--exploit":\r\n            opts["exploit"] = True\r Prieto''')

# fix accidental typo guard
text = text.replace("True Prieto", "True")

# 3) pass exploit flag into the pipeline
rep('enrich_cves=opts["enrich_cves"], persist_assets=True,\r\n        ).run()',
    'enrich_cves=opts["enrich_cves"], persist_assets=True,\r\n            exploit=opts["exploit"],\r\n        ).run()')

# 4) standalone exploit helper, inserted before _run_live_attack
helper = '''async def _run_exploit_direct(raw_args: str) -> None:
    """Exploit one known vulnerable URL directly: exploit <url> <kind> [--param P] [--login u:p]."""
    from urllib.parse import parse_qs, urlparse

    from backend.services import exploiter as ex
    from backend.services.python_scanner import clear_scan_cache, login_form

    parts = raw_args.split()
    if len(parts) < 2 or parts[1] not in ("sqli", "xss", "lfi", "rce"):
        rprint("[red]  Usage: exploit <url> <sqli|xss|lfi|rce> [--param name] "
               "[--login user:pass] [--cookie \\"a=b\\"] [--listener http://ip:8000][/red]")
        return
    url, kind = parts[0], parts[1]
    param = ""
    login = ""
    cookie = ""
    listener = ""
    i = 2
    while i < len(parts):
        if parts[i] == "--param" and i + 1 < len(parts):
            param = parts[i + 1]; i += 2
        elif parts[i] == "--login" and i + 1 < len(parts):
            login = parts[i + 1]; i += 2
        elif parts[i] == "--cookie" and i + 1 < len(parts):
            cookie = parts[i + 1]; i += 2
        elif parts[i] == "--listener" and i + 1 < len(parts):
            listener = parts[i + 1]; i += 2
        else:
            i += 1
    if not param:
        qs = parse_qs(urlparse(url).query)
        if not qs:
            rprint("[red]  No parameter found in URL — pass --param name[/red]")
            return
        param = next(iter(qs))
    jar: dict = {}
    if cookie:
        from backend.services.python_scanner import parse_cookie_string
        jar = parse_cookie_string(cookie)
    if login:
        user, _, secret = login.partition(":")
        if user and secret:
            attempt = await login_form(url, user, secret, cookies=jar or None)
            jar = attempt["cookies"]
    clear_scan_cache()
    rprint(f"  [bold red]EXPLOIT[/bold red] -> [cyan]{url}[/cyan] param [yellow]{param}[/yellow] kind [yellow]{kind}[/yellow]")
    point = {"url": url, "param": param, "method": "GET", "form": None}
    found = await ex.exploit_point(point, kind, cookies=jar or None, listener=listener)
    if not found:
        rprint("  [yellow]No proof of exploitation — the vulnerability may not be real.[/yellow]")
        return
    from backend.services.attack_pipeline import render_report
    result = {"tool": "exploit", "target": url, "findings": found,
              "severity_counts": {}, "finding_count": len(found), "duration": "0s"}
    _render_report(render_report(result))

'''
rep("async def _run_live_attack(target: str, deep: bool = False) -> None:",
    helper + "async def _run_live_attack(target: str, deep: bool = False) -> None:")

# 5) REPL dispatch for `exploit ...`
rep('''        elif lower in ("attack", "/attack", "autoattack", "/autoattack") or lower.startswith(''',
    '''        elif lower in ("exploit", "/exploit") or lower.startswith(("exploit ", "/exploit ")):
            raw_args = user_input.split(" ", 1)[1].strip() if " " in user_input else ""
            if not raw_args:
                rprint("[red]  Usage: exploit <url> <sqli|xss|lfi|rce> [--param name][/red]")
                continue
            await _run_exploit_direct(raw_args)
            continue

        elif lower in ("attack", "/attack", "autoattack", "/autoattack") or lower.startswith(''')

io.open(path, "w", encoding="utf-8", newline="").write(text)
print("patched cli.py OK")