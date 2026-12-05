Kaizen Intake Engine SSOT (owner consolidation ruling 2026-12-05): the canonical architecture, Gate 0 airlock, and Gate 4 outbound guard live exclusively in FluxNimbusAi/agentmail-receiver — native AgentMail custom domain + outbound WebSocket, zero Cloudflare forwarding.

See agentmail-receiver/docs/KAIZEN_INTAKE_ARCHITECTURE.md (ADR-KI-002):
- kaizen_gate0.py — deterministic airlock, 0 LLM tokens (7/7 tests)
- kaizen_guard4.py — schema-enforced outbound isolation, shadow-draft default, daily budget cap (8/8 tests)

The earlier Cloudflare-based ADR text that briefly lived in this repo (web#19) is superseded; agentmail-receiver is the only home. Do not build Kaizen intake anywhere else.
