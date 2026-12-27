data = open("cli.py", "rb").read()
i = data.find(b"Prieto")
print("Prieto idx:", i)
print(repr(data[i-120:i+80]))
</content>