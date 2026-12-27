import asyncio
from backend.services.attack_pipeline import LiveAttackPipeline as P

async def main():
    p = P("http://127.0.0.1:8099", deep=False, use_external_tools=False, enrich_cves=False)
    crawl = await p._attack_surface("http://127.0.0.1:8099")
    points = p._injection_points(crawl)
    print("POINTS:", points)
    for pt in points:
        found, confirmed = await p._test_point(pt)
        print("PT", pt, "-> confirmed:", confirmed)
        for f in found:
            print("   finding:", f.get("title"), f.get("source_tool"))

asyncio.run(main())