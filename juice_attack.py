import asyncio, sys
from backend.services.attack_pipeline import LiveAttackPipeline as P

async def main():
    p = P("http://localhost:3001", deep=True, use_external_tools=False, enrich_cves=False)
    res = await p.run()
    print("exploits_proven:", res.get("exploits_proven"))
    print("finding_count:", res.get("finding_count"))
    for f in res.get("findings", []):
        print("---", f.get("title"), "|", f.get("confidence"), "|", f.get("source_tool"))
        for e in f.get("evidence", [])[:3]:
            print("   *", e[:200])

asyncio.run(main())