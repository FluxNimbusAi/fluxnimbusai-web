// Same-origin JSON proxy for the live ledger strip.
// The browser never calls app.tandabill.world directly: that route sends no
// Access-Control-Allow-Origin, and its repo is frozen during review (issue #10).
// This function is the ONE place any page of fluxnimbusai.com reads chain stats.
interface LiveResponse {
  status(code: number): LiveResponse;
  setHeader(name: string, value: string): void;
  send(body: unknown): void;
}

const UPSTREAM = "https://app.tandabill.world/api/live-status";

export default async function handler(_req: unknown, res: LiveResponse): Promise<void> {
  try {
    const up = await fetch(UPSTREAM, { headers: { accept: "application/json" } });
    if (!up.ok) {
      throw new Error("upstream status " + up.status);
    }
    const body = await up.text();
    JSON.parse(body); // pass through valid JSON verbatim; anything else is a failure
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Cache-Control", "s-maxage=60, stale-while-revalidate=300");
    res.status(200).send(body);
  } catch {
    res.setHeader("Content-Type", "application/json");
    res.status(503).send({ error: "upstream" });
  }
}
