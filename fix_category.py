"""Fix ToolCategory.RECON -> ToolCategory.RECONNAISSANCE in registry.py"""

REGISTRY_PATH = r"c:\Users\whiar\.antigravity\kali ai\backend\services\tool_registry\registry.py"
content = open(REGISTRY_PATH, encoding="utf-8").read()
new_content = content.replace("ToolCategory.RECON,", "ToolCategory.RECONNAISSANCE,")
if new_content != content:
    open(REGISTRY_PATH, "w", encoding="utf-8").write(new_content)
    print("Fixed ToolCategory.RECON -> RECONNAISSANCE")
else:
    print("No change — was it already correct?")
