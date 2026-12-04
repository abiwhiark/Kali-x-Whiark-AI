# ⚡ Kali x Whiark AI — Autonomous Cybersecurity Operator

> **Whiark × Kali AI** is a professional-grade autonomous cybersecurity assistant and bug hunter.  
> Inspired by HexStrike AI — it uses real Kali Linux tools, opens terminals & browsers on your behalf,  
> runs OWASP ZAP scans, cracks passwords, and generates full penetration testing reports.  
> Powered by **Google Gemini API** with autonomous function calling.

---

## 🚀 Quick Install on Kali Linux (Copy & Paste)

```bash
# 1. Clone the repo
git clone https://github.com/abiwhiark/Kali-x-Whiark-AI.git
cd Kali-x-Whiark-AI

# 2. Install system dependencies
sudo apt update
sudo apt install python3 python3-pip python3-venv git -y

# 3. Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate

# 4. Upgrade pip
pip install --upgrade pip

# 5. Install all Python dependencies
pip install -r backend/requirements.txt

# 6. Set up your .env file
cp .env.example .env
nano .env
```

Inside `nano`, edit your `.env` to look like this:
```ini
GEMINI_API_KEY=AIza...your_key_here...
GEMINI_MODEL=gemini-2.5-flash
MAX_AGENT_ITERATIONS=10
MAX_TOOL_CALLS=15
TOOL_EXECUTION_TIMEOUT=120
ALLOWED_TARGETS=*
```
Save: `Ctrl+O` → `Enter` → `Ctrl+X`

```bash
# 7. Run Kali AI
python3 cli.py
```

---

## ⚔️ Live Attack Mode (`attack <target>`)

One command runs a real attack chain against a live site or host — **no Kali
binaries required and no API key required**:

```bash
python3 cli.py                 # then, inside the REPL:
KaliAI ❯ attack http://demo.testfire.net
KaliAI ❯ attack 192.168.1.10 deep     # deeper crawl + LFI/RCE on every parameter

# or one-shot
python3 cli.py -o "attack http://demo.testfire.net"
```

The chain, all over real network traffic:

1. DNS resolution + HTTP reachability (falls back http ↔ https)
2. TCP connect port scan with banner grabbing, flagged exposures (Redis, SMB, Docker, databases…)
3. Technology fingerprint + security header / cookie audit
4. TLS audit (protocols, weak ciphers, certificate expiry / self-signed)
5. Directory discovery + sensitive-file checks (`.env`, `.git`, backups, actuators, phpinfo…)
6. Crawl of pages, links, **HTML forms (GET and POST)** and every parameterised URL
7. Active injection tests: SQL injection (error + boolean blind), reflected XSS,
   local file inclusion, OS command injection — against GET parameters **and POST
   form fields**
8. External scanners (see below) against the same target
9. A Markdown report where every finding carries the request/response evidence that proved it

If a Kali binary is installed it is still used by the AI tools; this pipeline is the
part that always works. A finding is only reported when the target's own response
proves it — an unreachable target reports zero findings and says so.

### Real scanner engines (the useful half of HexStrike AI)

`attack` drives the real scanners the moment they exist on the machine. This is the
part of [HexStrike AI](https://github.com/0x4m4/hexstrike-ai) worth taking: a tool
table instead of ad-hoc calls, target-aware selection, parallel execution with a
per-tool timeout and one lighter retry, and every tool's own stdout parsed into
findings. Its HTTP server, MCP bridge and payload generators are not used — this is
a CLI.

```bash
sudo apt install -y nmap nikto whatweb sqlmap gobuster wpscan
# nuclei is ProjectDiscovery, not in apt:
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
```

| Scanner | When it runs | What you get |
|---|---|---|
| `nmap` | also installed | service and version discovery on the open ports |
| `whatweb` | target answers HTTP | the real technology stack (server, CMS, PHP/jQuery versions) |
| `nikto` | target answers HTTP | dangerous files, exposed admin panels, server misconfigurations |
| `nuclei` | target answers HTTP | CVE / exposure / misconfiguration templates (JSONL parsed) |
| `sqlmap` | `deep`, or when `--endpoint` URLs carry parameters | confirmed SQL injection with technique and payload |
| `gobuster` | `deep` and a wordlist exists | content discovery |
| `wpscan` | WordPress detected | core, plugin and theme vulnerabilities |
| `commix` | `deep` and a parameterised `--endpoint` | confirmed OS command injection |

```bash
python3 cli.py -o "attack https://target.example deep"
python3 cli.py -o "attack https://target.example deep --tools nmap,nuclei,sqlmap"
python3 cli.py -o "attack https://target.example --no-tools"   # dependency-free chain only
```

A scanner that is not installed is reported as *not installed* in the report, never
simulated. `--tools` restricts the run to the scanners you name, `--no-tools` turns
the stage off, and the scanners only ever talk to the target you passed. Inside the
REPL the `attack` command first asks you to confirm you own the target or have
written permission, and that confirmation is what authorises any of this traffic.

### Tool inventory and installing what is missing

The tool knows what the machine actually has — Kali Linux and Windows alike — and
installs a missing tool only after you say yes.

```bash
python3 cli.py -o "inventory"                 # platform, package managers, installed + missing
python3 cli.py -o "needs sql injection test on a wordpress site"
python3 cli.py -o "install nuclei"
```

Inside the REPL:

```
KaliAI ❯ inventory
KaliAI ❯ needs sql injection and xss on this wordpress site
KaliAI ❯ install sqlmap
KaliAI ❯ attack https://target.example deep
```

What each command does:

| Command | Behaviour |
|---|---|
| `inventory` | Detects the OS, the package managers present (`apt`, `dnf`, `pacman`, `apk`, `winget`, `choco`, `pip`, `go`), and scans PATH **plus** the usual install directories (`/usr/bin`, `/usr/local/bin`, `~/go/bin`, `%LOCALAPPDATA%\Programs`, WinGet links, Chocolatey, Scoop…). Lists every catalogued tool with the real binary path, the missing ones, and how many executables the system has in total. |
| `needs <request>` | Maps the request to the tools it implies (SQL injection → `sqlmap`, WordPress → `wpscan`, XSS → `dalfox`, packet capture → `tcpdump`…), marks which are already installed, and prints the install command for each missing one. Offers to install them. |
| `install <tool>` | Shows the exact command it will run, waits for `yes`, installs, then **re-checks PATH** and only reports success if the binary is really there. |
| `attack <target>` | Before sending traffic, lists any missing scanners the run would use and offers to install them. |

Safety rules baked in: nothing installs without an explicit `yes`; `sudo` is never
executed for you — when a plan needs root the command is printed for you to run;
and a tool that no package manager provides (for example Metasploit on Windows)
returns a manual hint instead of a fake success.

---

## ⚠️ Common Errors & Fixes

### Error: `git pull origin main` → `Your local changes to .env.example would be overwritten by merge`
Never put your API key in `.env.example` (put it in `.env`, which is ignored by git). To pull cleanly:
```bash
git checkout -- .env.example
git pull origin main
```

### Error: `ImportError: cannot import name 'genai' from 'google'`
```bash
# Fix: Install requirements inside the virtual environment
source venv/bin/activate
pip install --upgrade pip
pip install -r backend/requirements.txt
```
> Note: `cli.py` now automatically switches to `./venv` if present and includes a built-in Gemini REST fallback if `google-genai` is not installed.

### Error: `ModuleNotFoundError: No module named 'dotenv'`
```bash
pip install python-dotenv
```

### Error: `ModuleNotFoundError: No module named 'rich'`
```bash
pip install rich
```

### Error: `python3 cli.py` not working after install
```bash
# Make sure venv is ACTIVE (you must see (venv) in prompt)
source venv/bin/activate
python3 cli.py
```

### Error: `.env` file not found
```bash
cp .env.example .env
nano .env   # add your GEMINI_API_KEY
```

---

## 🔑 Getting a Free Gemini API Key

1. Go to → **https://aistudio.google.com/app/apikey**
2. Click **"Create API Key"**
3. Copy the key (starts with `AIza...`)
4. Paste it in your `.env` file as `GEMINI_API_KEY=AIza...`

---

## 🛠️ Install Kali Security Tools (for real scanning)

```bash
sudo apt install -y \
  nmap nikto gobuster dirb whatweb \
  hydra john sqlmap wpscan masscan \
  subfinder amass zaproxy \
  xterm firefox-esr
```

> Without these, Kali AI falls back to built-in Python probes that still run real TCP, HTTP, TLS and DNS checks — never simulated output.  
> With them installed, **real live scanning** happens.

---

## 💻 Usage — CLI Commands

Start the CLI:
```bash
source venv/bin/activate
python3 cli.py
```

### 🎯 Set a Target & Scan
```
KaliAI ❯ target testphp.vulnweb.com        # authorize target
KaliAI ❯ scan testphp.vulnweb.com          # full AI assessment
KaliAI ❯ nmap scan on testphp.vulnweb.com  # nmap only
KaliAI ❯ sqlmap on http://testphp.vulnweb.com/artists.php?artist=1
KaliAI ❯ find subdomains of vulnweb.com
KaliAI ❯ check ssl on testphp.vulnweb.com
KaliAI ❯ wordpress scan on target.com
```

### 🖥️ Terminal Launcher (opens real Kali terminals)
```
KaliAI ❯ open terminal nmap -sV testphp.vulnweb.com
KaliAI ❯ open tool nikto on testphp.vulnweb.com
KaliAI ❯ open tool gobuster on http://testphp.vulnweb.com
KaliAI ❯ open metasploit
KaliAI ❯ terminals    # list open terminal sessions
```

### 🌐 Browser Launcher (opens real Firefox/Chromium)
```
KaliAI ❯ open browser https://testphp.vulnweb.com
KaliAI ❯ browse zap https://testphp.vulnweb.com    # through ZAP proxy
KaliAI ❯ open zap                                  # open ZAP GUI
```

### 🕷️ OWASP ZAP Auto-Scanner
```
KaliAI ❯ target testphp.vulnweb.com
KaliAI ❯ zap scan http://testphp.vulnweb.com
# → Starts ZAP daemon
# → Opens Firefox (you watch it crawl live!)
# → Spiders all pages
# → Runs active attack scan
# → Generates full report with CVSS/CWE
```

### 🔑 Password Cracking
```
KaliAI ❯ brute force ssh on 192.168.1.1
KaliAI ❯ crack hashes /path/to/hashes.txt
```

### 📂 File Access
```
KaliAI ❯ read file /etc/passwd
KaliAI ❯ ls /home/kali/
```

### 💬 Chat (like ChatGPT)
```
KaliAI ❯ what is SQL injection?
KaliAI ❯ how do I exploit CVE-2021-44228?
KaliAI ❯ explain OWASP Top 10
KaliAI ❯ write a python port scanner
```

### ⚙️ Other Commands
```
KaliAI ❯ tools           # list AI-registered tools
KaliAI ❯ kali tools      # list all 28 Kali tools + install status
KaliAI ❯ help            # full command reference
KaliAI ❯ target *        # HexStrike Mode: allow ALL targets
KaliAI ❯ yes             # confirm authorization for current target
KaliAI ❯ clear           # clear screen
KaliAI ❯ quit            # exit
```

---

## 🗂️ Project Structure

```
Kali-x-Whiark-AI/
├── cli.py                              # 🖥️  Main terminal CLI
├── .env.example                        # 📋 Copy to .env and add API key
├── backend/
│   ├── requirements.txt                # 📦 Python dependencies
│   ├── services/
│   │   ├── agent/orchestrator.py       # 🧠 AI decision loop
│   │   ├── kali_tool_runner.py         # ⚔️  27 Kali tools runner
│   │   ├── terminal_launcher.py        # 🖥️  Open real terminals
│   │   ├── browser_launcher.py         # 🌐 Open real browsers
│   │   ├── zap_scanner.py              # 🕷️  OWASP ZAP automation
│   │   ├── password_cracker.py         # 🔑 Hydra / John / Hashcat
│   │   ├── file_access.py              # 📂 Secure file reader
│   │   ├── security/
│   │   │   ├── validator.py            # 🛡️  Security validator
│   │   │   └── consent_gate.py         # ✅ Authorization consent gate
│   │   ├── tool_registry/registry.py   # 🗄️  Tool registry
│   │   ├── gemini/client.py            # 🤖 Multi-provider AI client
│   │   ├── analysis/
│   │   │   ├── normalizer.py           # Finding normalizer
│   │   │   └── correlator.py           # Finding correlator
│   │   └── reporting/generator.py      # 📊 Report generator
│   └── tests/                          # ✅ Pytest test suite
```

---

## 🔒 Security & Legal Notice

This tool uses a **Consent Gate** model (same as Metasploit, Burp Suite, Nessus):

- You can scan **any target** after typing `target <host>` or `yes`
- By doing so you confirm you **own the system** or have **written authorization**
- **Unauthorized scanning is illegal** — you are solely responsible
- All consent events are logged with timestamps

---

## 🧰 All 28 Supported Kali Tools

| Category | Tools |
|----------|-------|
| Recon / Ports | `nmap`, `masscan` |
| Web Scanning | `nikto`, `nuclei`, `wpscan` |
| Directory Brute | `gobuster`, `dirb` |
| Fingerprinting | `whatweb`, `curl`, `wget` |
| Injections | `sqlmap`, `xssstrike`, `commix` |
| Password Cracking | `hydra`, `john`, `hashcat`, `aircrack-ng` |
| DNS / Subdomains | `subfinder`, `amass`, `fierce`, `dnsrecon` |
| SSL / TLS | `sslyze`, `testssl` |
| Exploitation | `metasploit` |
| SMB | `enum4linux`, `smbclient` |
| Web App | `burpsuite` |

---

## 👨‍💻 Built by

**Whiark × Kali AI Team**  
Inspired by: HexStrike AI, Metasploit, Burp Suite  
Powered by: Google Gemini API, Kali Linux, Python
