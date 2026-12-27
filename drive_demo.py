import asyncio
from backend.services.attack_pipeline import LiveAttackPipeline as AttackPipeline

async def main():
    p = AttackPipeline("http://127.0.0.1:8099", deep=False, use_external_tools=False, enrich_cves=False, persist_assets=False)
    res = await p.run()
    print("RESULT_KEYS:", sorted(res.keys()))
    print("exploits_proven:", res.get("exploits_proven"))
    print("finding_count:", res.get("finding_count"))
    for f in res.get("findings", []):
        print("---", f.get("title"), "|", f.get("confidence"), "|", f.get("source_tool"))
        for e in f.get("evidence", [])[:4]:
            print("   *", e[:180])

asyncio.run(main())