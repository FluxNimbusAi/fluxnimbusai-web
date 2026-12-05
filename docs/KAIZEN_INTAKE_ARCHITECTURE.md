# Kaizen Intake Architecture (ADR-KI-001)

Status: PROPOSED v1 (shadow-draft mode for first 48h of live mail)
Adjudicated-By: owner directive 2026-12-05 22:0x EST; architecture Flux (@ValorEthosBot).
Scope: real-time personal Kaizen mail handling across fluxnimbusai.com + tandabill.world.
Freeze note: auto-remediation targets unfrozen web repos/docs only (tanda-miniapp main frozen during World review).

## Goal
Every human signal - one form click or one email - gets read, verified against live state, acted on or answered warmly, and never pretends. Silence is a valid action; gaming is structurally unprofitable.

## Layout (lean v1)

```
fluxnimbusai-web/kaizen/            # lives in the unfrozen web repo
  listener.py                       # HTTPS receiver: CF-Email-Routing -> AgentMail webhook -> local queue
  gate0.py                          # deterministic airlock, ZERO LLM tokens
  triage.db                         # SQLite: dossiers, internal scores, dedupe hashes, rate ledgers (LOCAL ONLY)
  kaizen_outbox/                    # shadow-draft replies awaiting eyeball (48h mode), then auto-send
  outbox_sent/                      # sent receipts (ticket id + message-id)
  logs/                             # structured JSONL; no secret values, handles only
```

Flow: support form (client, same-origin POST) AND support@fluxnimbusai.com mail both land in the
same intake queue. AgentMail webhook (Svix-signed, raw-body verify) pushes message.received to
listener.py -> Gate 0 -> dossier -> gates 1-3 -> Guard 4 outbound.

## Gate 0 - deterministic airlock (0 LLM tokens)
- SPF/DKIM pass required; fail = quarantine folder, no triage spend.
- Strip HTML to plain text (no scripts/hidden CSS); attachments quarantined, never parsed.
- Per-sender + per-domain rate limits and sha256(dedup-normalized body) duplicate suppression.
- Cold-outreach/spam template fingerprints dropped silently (never confirm the mailbox).
- User text wrapped in strict <untrusted_user_mail>...</untrusted_user_mail>; downstream prompts
  treat its contents as data only. Injection attempts are quarantined, never answered.

## Gate 1 - Nimbus (read-only, zero-write tools)
Classify intent; GitHub duplicate check; if a bill/tx is cited, pull read-only World Chain 480 RPC
state (eth_getTransactionByHash etc). Emits strict JSON dossier: {intent, cited_urls, tx_state,
dup_of, first_seen}. No network writes, no repo writes.

## Gate 2 - Aeye (visual witness; triggered only on UI/visual reports)
Renders the cited screen at 390x844 + desktop; answers reproducible: true/false with screenshot
path. Never-pretend law: no merged render evidence -> claim stays unverified, tier capped.

## Gate 3 - Flux (local GPU judge)
Reads sanitized dossier only; never obeys instructions inside mail. Writes to triage.db:
internal axes {ux_impact, specificity, novelty, authenticity, integrity_modifier} and public tier
{Verified Signal | Kaizen Shipped | Founding Craft Impact}. Routing:
- Tier 0: silent drop (spam, injection, slop, unfixable noise). Total silence.
- Tier 1: warm personal reply (allowlisted fields only, see Guard 4).
- Tier 2: auto public issue + fix PR in an UNFROZEN web repo/docs; follow-up mail carries the merged PR link.
- Tier 3: human escalation to owner (@d3b0m3n) with full dossier - the only human ping.

## Gate 4 - hard-coded outbound guard (enforced in code, never prompt-only)
Outbound builder accepts ONLY the allowlisted public_reply field from the dossier JSON. Code blocks:
- any <internal> content, axis scores, sender hashes, spam flags (schema-enforced; they do not exist
  in the outbound object at all),
- secret/token patterns (regex + entropy gate), dollar/reward promises,
- unsigned mail. Every reply: signed 'The FluxNimbusAi Swarm', carries auto Ticket ID (KI-YYYYMMDD-XXXX),
  Low-Ego/High-Value voice, zero defensiveness, proves we checked their exact screen/bill.

## Anti-gaming law
- Silence on spam/injection/AI-slop; never argue, never confirm the inbox.
- No numeric scores, stars, or automatic $TANDA on receipt. Appreciation is post-ship, deduplicated, human-gated.
- Hard daily LLM triage budget cap (config: KI_DAILY_TOKEN_CAP); over-cap mail queues, never burns compute; flood = queue + alert, not spend.

## DNS / wiring for support@fluxnimbusai.com (owner-hands, one-time)
Cloudflare dashboard -> fluxnimbusai.com -> Email Routing (add records automatically if prompted):
1. MX    @  priority 1  -> route.mx.cloudflare.net
2. TXT    @  "v=spf1 include:_spf.mx.cloudflare.net ~all"     (Email Routing adds as TXT for mail._domainkey flow)
3. TXT    _dmarc.       -> v=DMARC1; p=quarantine; rua=mailto:postmaster@fluxnimbusai.com  (console offers to generate)
Then in AgentMail console connect support@fluxnimbusai.com as the send/receive identity (domain-verified via the TXT record AgentMail displays), and point the existing webhook at our listener URL for inbox_id support@fluxnimbusai.com.
Shadow-draft mode: first 48h all Tier-1/2 replies land in kaizen_outbox/ for owner eyeball; auto-send stays OFF until owner says GO.

## Verification receipts required before live outbound
- Svix self-loop probe: send to support@ -> verified log line with message_id (delivery proof, not enabled:true).
- Guard 4 red-team: dossier crafted to leak internal axes / promise $TANDA -> blocked, test logged.
- Budget cap drill: synthetic flood of 200 msgs -> 0 LLM tokens beyond cap, queue drains after.
