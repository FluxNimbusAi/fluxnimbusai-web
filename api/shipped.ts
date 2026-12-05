// Shipped-This-Week feed: real merged PRs across the four swarm repos, fetched
// server-side at request time (60-min edge cache), allowlisted to
// {repo,number,title,url,mergedAt}. The page's static list remains as the
// no-JS / failure fallback — this endpoint is progressive enhancement only.
interface Res { status(code: number): Res; setHeader(n: string, v: string): void; send(b: unknown): void; }

const REPOS = ["tanda-miniapp", "tanda", "tandabill-website", "fluxnimbusai-web"];
const WINDOW_DAYS = 7;

export default async function handler(_req: unknown, res: Res): Promise<void> {
  try {
    const since = new Date(Date.now() - WINDOW_DAYS * 864e5).toISOString();
    const items: Record<string, unknown>[] = [];
    for (const repo of REPOS) {
      const u = `https://api.github.com/repos/FluxNimbusAi/${repo}/pulls?state=closed&sort=updated&direction=desc&per_page=30`;
      const r = await fetch(u, { headers: { accept: "application/vnd.github+json", "user-agent": "fluxnimbusai-web-feed" } });
      if (!r.ok) continue;
      for (const p of (await r.json()) as any[]) {
        if (p.merged_at && p.merged_at >= since) {
          items.push({ repo, number: p.number, title: String(p.title).slice(0, 120), url: p.html_url, mergedAt: p.merged_at });
        }
      }
    }
    items.sort((a, b) => String(b.mergedAt).localeCompare(String(a.mergedAt)));
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Cache-Control", "s-maxage=3600, stale-while-revalidate=86400");
    res.status(200).send({ items: items.slice(0, 12), generatedAt: new Date().toISOString() });
  } catch {
    res.setHeader("Content-Type", "application/json");
    res.status(503).send({ error: "upstream" });
  }
}
