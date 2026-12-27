import io

text = io.open("cli.py", encoding="utf-8", newline="").read()
old = '        elif token == "--exploit":\r\n Prieto\r\n            opts["use_tools"] = False'
new = ('        elif token == "--exploit":\r\n'
       '            opts["exploit"] = True\r\n'
       '        elif token == "--no-tools":\r\n'
       '            opts["use_tools"] = False')
print("occurrences:", text.count(old))
assert text.count(old) == 1
text = text.replace(old, new)
io.open("cli.py", "w", encoding="utf-8", newline="").write(text)
print("patched")