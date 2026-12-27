import asyncio
from backend.services.attack_pipeline import LiveAttackPipeline as P

async def main():
    p = P("http://localhost:3001", deep=True, use_external_tools=False, enrich_cves=False)
    crawl = await p._attack_surface("http://localhost:3001")
    print("CRAWL KEYS:", sorted(crawl.keys()))
    for k, v in crawl.items():
        if isinstance(v, list):
            print(k, "count:", len(v), "sample:", v[:3])
        else:
            print(k, ":", str(v)[:200])
    points = p._injection_points(crawl)
    print("INJECTION POINTS:", len(points))
    for pt in points[:10]:
        print(" ", pt)

asyncio.run(main())