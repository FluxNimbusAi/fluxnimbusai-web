# Kaizen Intake - Pointer

The Kaizen intake engine has ONE canonical home: **FluxNimbusAi/agentmail-receiver**
(owner SSOT ruling, 2026-12-05). Architecture, Gate 0 airlock, Gate-4 outbound
guard, triage.db schema, and the outbound WebSocket consumer all live and evolve
there. Transport: native AgentMail custom domain (DKIM/SPF/DMARC owned by
AgentMail) + outbound WebSocket, zero Cloudflare forwarding, zero open home
ports. The valorcorp@agentmail.to inbox stays isolated for internal CI alerts.

This repo keeps only the consumer-facing doors that feed it:
the /tandabill/support form and, once bound, support@fluxnimbusai.com.
No ADR, no scripts, no drift - read the receiver repo.
