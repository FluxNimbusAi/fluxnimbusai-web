// V1-D F3b smoke — api/monitoring.js contract test.
// Calls the real handler (no Vercel) with deps injection and asserts the
// decree contract: 405 non-POST, 204 DSN unset, 413 oversized, 403 envelope
// host/projectId mismatch, 429 rate limit, scrubbed + header-stripped
// forward to the env-derived target, 504 timeout, 502 forward failure.
// Pure Node ESM — zero external deps (no node_modules needed).
// Pattern: scripts/og_smoke.mjs.
import handler from "../api/monitoring.js";
import { MAX_BODY_BYTES, REDACTED } from "../lib/sentry_scrubber.js";

const ENV_DSN = "https://public@ingest.example.com/42";
const ADDR = "0x1234567890abcdef1234567890abcdef12345678";

let pass = 0;
let fail = 0;
function check(name, cond) {
  if (cond) {
    pass += 1;
    console.log(`  ok   ${name}`);
  } else {
    fail += 1;
    console.error(`  FAIL ${name}`);
  }
}

function fakeRes() {
  const r = { statusCode: 0, headers: {}, body: null, ended: false };
  r.status = (c) => {
    r.statusCode = c;
    return r;
  };
  r.setHeader = (k, v) => {
    r.headers[String(k).toLowerCase()] = v;
  };
  r.json = (o) => {
    r.body = JSON.stringify(o);
    r.ended = true;
    return r;
  };
  r.send = (b) => {
    r.body = typeof b === "string" ? b : String(b);
    r.ended = true;
    return r;
  };
  r.end = (b) => {
    if (b !== undefined && b !== null) r.send(b);
    r.ended = true;
    return r;
  };
  return r;
}

function makeReq(method, body, headers = {}) {
  const h = {};
  for (const [k, v] of Object.entries(headers)) h[k.toLowerCase()] = v;
  return { method, headers: h, body, query: {} };
}

function envelope(dsn) {
  return [
    JSON.stringify({ event_id: "e1", dsn }),
    JSON.stringify({ type: "transaction", transaction: "/save" }),
    JSON.stringify({ payload: { nonce: "n0nce", wallet: ADDR, note: "ping @mallory" } }),
  ].join("\n");
}

// 1. Non-POST -> 405
{
  const res = fakeRes();
  await handler(makeReq("GET", ""), res, { env: { SENTRY_DSN: ENV_DSN } });
  check("GET -> 405", res.statusCode === 405);
}

// 2. DSN unset -> 204 (inert sink)
{
  const res = fakeRes();
  await handler(makeReq("POST", "anything"), res, { env: {} });
  check("DSN unset -> 204", res.statusCode === 204 && res.ended);
}

// 3. Oversized body -> 413
{
  const res = fakeRes();
  await handler(
    makeReq("POST", "x".repeat(MAX_BODY_BYTES + 1)),
    res,
    { env: { SENTRY_DSN: ENV_DSN } },
  );
  check("oversized -> 413", res.statusCode === 413);
}

// 4. Envelope header mismatch -> 403 (host AND projectId)
{
  const mk = (dsn) => `${JSON.stringify({ event_id: "e1", dsn })}\n{"type":"transaction"}`;
  const r1 = fakeRes();
  await handler(makeReq("POST", mk("https://k@evil.example/42")), r1, {
    env: { SENTRY_DSN: ENV_DSN },
  });
  check("bad host -> 403", r1.statusCode === 403);
  const r2 = fakeRes();
  await handler(makeReq("POST", mk("https://k@ingest.example.com/99")), r2, {
    env: { SENTRY_DSN: ENV_DSN },
  });
  check("bad projectId -> 403", r2.statusCode === 403);
}

// 5. Happy path: scrubbed forward, stripped headers, env-derived target
{
  let captured = null;
  const deps = {
    env: { SENTRY_DSN: ENV_DSN, SENTRY_AUTH_TOKEN: "tok-secret-xyz" },
    fetch: async (target, init) => {
      captured = { target, init };
      return { status: 200, text: async () => "ok" };
    },
  };
  const body = envelope(ENV_DSN).replace(
    '"wallet":"',
    `"secret":"tok-secret-xyz","wallet":"`,
  );
  const res = fakeRes();
  await handler(
    makeReq("POST", body, {
      "content-type": "application/x-sentry-envelope",
      cookie: "session=***",
      authorization: "Bearer t",
      "x-forwarded-for": "2001:db8:abcd:1234::9",
    }),
    res,
    deps,
  );
  check("happy -> 200 passthrough", res.statusCode === 200 && res.body === "ok");
  check(
    "target is env-derived",
    captured?.target === "https://ingest.example.com/api/42/envelope/",
  );
  const fwd = String(captured?.init?.body ?? "");
  check("nonce scrubbed", !fwd.includes("n0nce") && fwd.includes(REDACTED));
  check("address scrubbed", !fwd.includes(ADDR));
  check("handle scrubbed", !fwd.includes("@mallory"));
  check("server secret scrubbed", !fwd.includes("tok-secret-xyz"));
  const fh = captured?.init?.headers ?? {};
  check("cookie stripped", !("cookie" in fh));
  check("authorization stripped", !("authorization" in fh));
  check("x-forwarded-for stripped", !("x-forwarded-for" in fh));
}

// 6. Rate limit: 31st request from the same /64 within the window -> 429
//    (module-level limiter; dedicated IP so earlier tests don't interfere)
{
  const deps = {
    env: { SENTRY_DSN: ENV_DSN },
    fetch: async () => ({ status: 200, text: async () => "" }),
  };
  let last = 0;
  for (let i = 0; i < 31; i += 1) {
    const res = fakeRes();
    await handler(
      makeReq("POST", "{}", { "x-forwarded-for": "198.51.100.77" }),
      res,
      deps,
    );
    last = res.statusCode;
  }
  check("31st from same /64 -> 429", last === 429);
}

// 7. Forward timeout -> 504
{
  const deps = {
    env: { SENTRY_DSN: ENV_DSN },
    fetch: async () => {
      const e = new Error("The operation was aborted due to timeout");
      e.name = "TimeoutError";
      throw e;
    },
  };
  const res = fakeRes();
  await handler(
    makeReq("POST", "{}", { "x-forwarded-for": "198.51.100.78" }),
    res,
    deps,
  );
  check("forward timeout -> 504", res.statusCode === 504);
}

// 8. Forward failure -> 502
{
  const deps = {
    env: { SENTRY_DSN: ENV_DSN },
    fetch: async () => {
      throw new Error("ECONNRESET");
    },
  };
  const res = fakeRes();
  await handler(
    makeReq("POST", "{}", { "x-forwarded-for": "198.51.100.79" }),
    res,
    deps,
  );
  check("forward failure -> 502", res.statusCode === 502);
}

console.log(`SMOKE monitoring_tunnel: pass=${pass} fail=${fail}`);
if (fail > 0) process.exit(1);
console.log("SMOKE_PASS monitoring_tunnel_smoke");