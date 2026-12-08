// Alias /api/live-status -> /api/live for fleet-wide live-status parity across
// app.tandabill.world, tandabill.world, and fluxnimbusai.com.
type Req = { url?: string; headers?: Record<string, string | string[] | undefined> };
type Res = {
  status: (code: number) => Res;
  setHeader: (name: string, value: string) => void;
  send: (body: string) => void;
  json: (body: unknown) => void;
};
type Handler = (req: Req, res: Res) => Promise<void> | void;

export default async function handler(req: Req, res: Res): Promise<void> {
  try {
    const mod = (await import("./live.js")) as unknown as { default?: Handler };
    if (typeof mod?.default === "function") {
      await mod.default(req, res);
      return;
    }
  } catch {
    // Fallback below if Vercel lambda isolation excludes sibling ./live.js.
  }

  try {
    const upstream = await fetch("https://fluxnimbusai.com/api/live", {
      signal: AbortSignal.timeout(4000),
    });
    const body = await upstream.json();
    res.setHeader("Cache-Control", "public, s-maxage=20, stale-while-revalidate=60");
    res.status(upstream.ok ? 200 : 502).json(body);
  } catch (err) {
    res.status(503).json({
      indexed: false,
      source: "degraded",
      error: err instanceof Error ? err.message : "live-status unavailable",
    });
  }
}
