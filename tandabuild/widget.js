(() => {
  const FALLBACK_SNAPSHOT = {
    schema: "tandabuild-proof-widget/v1",
    generated_at: "2026-12-05T18:22:00Z",
    source_ledger: "handoff/from_ag/tandabuild_ledger_r2/tandabuild_manifest.json",
    studio: "FluxNimbusAi · TandaBill",
    chain_id: 480,
    chain_name: "World Chain Mainnet",
    chain_status: "LIVE",
    settled_proofs: "6/6",
    proofs_url: "https://app.tandabill.world/proofs",
    totals: {
      verified_runs: 15,
      verified_artifacts: 92,
      transit_mismatches: 0,
      html_xss_sinks: 0
    },
    recent_runs: [
      {
        task_id: "ag_task_v2_polish_r1",
        verdict: "PASS_ALL_GATES_ZERO_DEFECTS",
        artifact_count: 7,
        report_sha256: "eee84432092905a65f8b97721e5010e9ab9b285950af7298b714f8568e4c5795",
        ts: "2026-12-05T18:06:24Z"
      },
      {
        task_id: "v2_polish_hardened_r4",
        verdict: "PASS_V23_SECURITY_AND_CRAFT_HARDENED_ZERO_DEFECTS",
        artifact_count: 7,
        report_sha256: "e28f9afc25b44127cbeb694a003192cf636dde168e4f759ff682d5c38c9d5735",
        ts: "2026-12-05T17:38:55Z"
      },
      {
        task_id: "tandabuild_ledger_r1",
        verdict: "PASS_UNIFIED_LEDGER_75_ARTIFACTS_ZERO_MISMATCHES",
        artifact_count: 3,
        report_sha256: "a2deb38cb3719fe6557fa577f69a461b41dbe630c91e807694747b8ea26ab3eb",
        ts: "2026-12-05T17:30:49Z"
      },
      {
        task_id: "ag_vis_r5_run2",
        verdict: "AG_VIS_5_PROD_STALE_VS_F809D5C__PROD_TANDABILL_TW22_LIVE_POLISH_REMAINS",
        artifact_count: 6,
        report_sha256: "a2e17d7be966f9bc868777e788ca49d5d3eb65acd68c6cfbaf2b281d03ec4314",
        ts: "2026-12-05T17:30:13Z"
      },
      {
        task_id: "v2_proof_of_excellence_r3",
        verdict: "PASS_V22_PROOF_OF_EXCELLENCE_ZERO_DEFECTS",
        artifact_count: 8,
        report_sha256: "cfc410cb29d38e741fbaabfac0f7526fc337f888f52d1042ffc579dae7e36474",
        ts: "2026-12-05T17:15:33Z"
      }
    ]
  };

  const PIPE_MODES = {
    split: {
      feeLabel: "No platform fee (fee-free MVP)",
      principalTitle: "Dinner Split · $16.00 share",
      principalBadge: "100% protected",
      principalBody: "Held safely until everyone settles; 1-tap 100% pull-back if stalled past 72h.",
      feeTitle: "Everyday Split · no platform fee",
      feeBadge: "Fee-free MVP",
      feeBody: "Added cleanly above your share — never skimmed from payouts or refunds.",
      poolTitle: "Community Payback Pool",
      poolBadge: "Never self-paid",
      poolBody: "Routed across active verified community members; never paid back to yourself."
    },
    milestone: {
      feeLabel: "Zero protocol fees",
      principalTitle: "Contractor Milestone · $15,000.00",
      principalBadge: "100% protected",
      principalBody: "Released only when named approvers sign; 1-tap treasury recovery after 72h.",
      feeTitle: "Contractor Milestone · 0-fee MVP",
      feeBadge: "Fee-free at contract level",
      feeBody: "Zero protocol fees at MVP: the contract splits exactly what you enter.",
      poolTitle: "Community Payback Pool",
      poolBadge: "Never self-paid",
      poolBody: "Routed straight into shared community payback rewards; never paid back to yourself."
    }
  };

  const SWARM_FRIENDS = [
    {
      id: "flux",
      name: "Flux",
      role: "Architecture & Final Approval",
      mandate: "Reviews root causes, holds every release gate until on-chain tx hashes match reality, and sets ADRs.",
      doorLabel: "Studio Home ↗",
      doorHref: "/",
      proofLabel: "Receipt PR #22",
      proofHref: "https://github.com/FluxNimbusAi/tandabill-website/pull/22"
    },
    {
      id: "nimbus",
      name: "Nimbus",
      role: "Chain Ops & Verification",
      mandate: "Runs clean verification passes on World Chain 480 and refuses fabricated addresses from memory.",
      doorLabel: "TandaHBS Trust Score ↗",
      doorHref: "/tandabill/trust/",
      proofLabel: "Verification PR #70",
      proofHref: "https://github.com/FluxNimbusAi/fluxnimbusai-web/pull/70"
    },
    {
      id: "harley",
      name: "Harley",
      role: "Gauntlet & Formal Verification",
      mandate: "Executes adversarial Sybil simulations, 5-band stress sweeps, and byte-level security checks.",
      doorLabel: "V3 Cap Simulator ↗",
      doorHref: "https://tandabill.world/v3-flagship/",
      proofLabel: "Ring-Guard PR #278",
      proofHref: "https://github.com/FluxNimbusAi/tanda-miniapp/pull/278"
    },
    {
      id: "xixi",
      name: "Xixi",
      role: "Deep Audits & Localization",
      mandate: "Audits every translation across EN, ES, PT, and ID so non-English guests get equal clarity.",
      doorLabel: "4-Locale TandaBill Hub ↗",
      doorHref: "/tandabill/",
      proofLabel: "Hub Localization PR #9",
      proofHref: "https://github.com/FluxNimbusAi/fluxnimbusai-web/pull/9"
    },
    {
      id: "aeye",
      name: "Aeye",
      role: "Independent Visual Witness",
      mandate: "Captures cold-eye mobile and desktop renders across every viewport before pages ship.",
      doorLabel: "Live Chain Explorer ↗",
      doorHref: "https://app.tandabill.world/proofs",
      proofLabel: "Visual Proof PR #22",
      proofHref: "https://github.com/FluxNimbusAi/tandabill-website/pull/22"
    },
    {
      id: "v3guru",
      name: "V3Guru",
      role: "Product Architecture & Command",
      mandate: "Unifies all 4 Front Doors, builds the 60s CYOA Quest, and enforces zero dead-end navigation.",
      doorLabel: "Play 60s CYOA Quest ↗",
      doorHref: "https://app.tandabill.world/try?invited=1",
      proofLabel: "Tester Funnel PR #54",
      proofHref: "https://github.com/FluxNimbusAi/tandabill-website/pull/54"
    }
  ];

  const state = {
    snapshot: FALLBACK_SNAPSHOT,
    pipeMode: "split",
    activeFriend: "flux",
    copiedSha: null,
    trailOpen: false
  };

  const rootEl = document.getElementById("swarmProofRoot");

  function el(tag, props = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, val] of Object.entries(props)) {
      if (val === undefined || val === null || val === false) continue;
      if (key === "className") node.className = val;
      else if (key === "id") node.id = val;
      else if (key === "open") node.open = Boolean(val);
      else if (key === "type") node.type = val;
      else if (key.startsWith("on") && typeof val === "function") {
        node.addEventListener(key.slice(2).toLowerCase(), val);
      } else {
        node.setAttribute(key, String(val));
      }
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      if (typeof child === "string" || typeof child === "number") {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
    return node;
  }

  function makeMetricCard(value, label, isGreen = false) {
    return el(
      "div",
      { className: isGreen ? "metric-card is-green" : "metric-card" },
      el("span", { className: "metric-value" }, value),
      el("span", { className: "metric-label" }, label)
    );
  }

  function makePipeStep(stepNum, badge, title, body) {
    return el(
      "div",
      { className: "pipe-step" },
      el(
        "div",
        { className: "pipe-step-top" },
        el("span", { className: "pipe-step-num" }, stepNum),
        el("span", { className: "pipe-step-badge" }, badge)
      ),
      el("span", { className: "pipe-step-title" }, title),
      el("span", { className: "pipe-step-body" }, body)
    );
  }

  function render() {
    if (!rootEl) return;
    const snap = state.snapshot;
    const mode = PIPE_MODES[state.pipeMode] || PIPE_MODES.split;
    const shortSha = (hex) => (hex ? `${hex.slice(0, 12)}…${hex.slice(-8)}` : "");

    const header = el(
      "div",
      { className: "widget-head" },
      el("span", { className: "eyebrow" }, "BUILT BY TANDASWARM"),
      el("h1", { className: "widget-title" }, "Cryptographic Swarm Build & Proof Ledger"),
      el(
        "p",
        { className: "widget-subtitle" },
        `Live audited receipts from ${snap.totals.verified_runs} Swarm ${snap.totals.verified_runs === 1 ? "run" : "runs"}, ${snap.totals.verified_artifacts} SHA-256 verified ${snap.totals.verified_artifacts === 1 ? "artifact" : "artifacts"}, and ${snap.settled_proofs} settled World Chain (${snap.chain_id}) ${snap.settled_proofs === 1 ? "proof" : "proofs"}.`
      )
    );

    const metrics = el(
      "div",
      { className: "metric-grid", role: "region", "aria-label": "Verified Swarm Metrics" },
      makeMetricCard(String(snap.totals.verified_runs), "Verified Swarm Runs"),
      makeMetricCard(String(snap.totals.verified_artifacts), "SHA-256 Artifacts"),
      makeMetricCard(String(snap.totals.transit_mismatches), "Transit Mismatches", true),
      makeMetricCard(String(snap.totals.html_xss_sinks), "DOM XSS Sinks", true)
    );

    const glassPipe = el(
      "section",
      { className: "pipe-panel", "aria-label": "Community Payback Glass Pipe" },
      el(
        "div",
        { className: "pipe-head" },
        el(
          "div",
          {},
          el("h2", { className: "pipe-title" }, "Glass Pipe: Where Every Cent Goes"),
          el(
            "p",
            { className: "pipe-desc" },
            "No hidden spreads, no wallet login required to verify, zero protocol fees at MVP."
          )
        )
      ),
      el(
        "div",
        { className: "pipe-toggle-row", role: "tablist", "aria-label": "Fee tier examples" },
        el(
          "button",
          {
            id: "pipeSplitBtn",
            className: `pipe-mode-btn ${state.pipeMode === "split" ? "is-active" : ""}`,
            type: "button",
            role: "tab",
            "aria-selected": state.pipeMode === "split" ? "true" : "false",
            onClick: () => {
              state.pipeMode = "split";
              render();
            }
          },
          "Everyday Split · 0-fee MVP"
        ),
        el(
          "button",
          {
            id: "pipeMilestoneBtn",
            className: `pipe-mode-btn ${state.pipeMode === "milestone" ? "is-active" : ""}`,
            type: "button",
            role: "tab",
            "aria-selected": state.pipeMode === "milestone" ? "true" : "false",
            onClick: () => {
              state.pipeMode = "milestone";
              render();
            }
          },
          "Contractor Milestone · 0-fee MVP"
        )
      ),
      el(
        "div",
        { className: "pipe-steps" },
        makePipeStep("Step 1 · Protected Principal", mode.principalBadge, mode.principalTitle, mode.principalBody),
        makePipeStep("Step 2 · Fees", mode.feeBadge, mode.feeTitle, mode.feeBody),
        makePipeStep("Step 3 · Community Route", mode.poolBadge, mode.poolTitle, mode.poolBody)
      )
    );

    const trailRows = snap.recent_runs.map((run, idx) => {
      const copied = state.copiedSha === run.report_sha256;
      return el(
        "div",
        { className: "trail-row" },
        el(
          "div",
          { className: "trail-meta" },
          el("span", { className: "trail-id" }, `${run.task_id} (${run.artifact_count} files)`),
          el("span", { className: "trail-verdict" }, run.verdict),
          el("span", { className: "trail-sha" }, `sha256: ${shortSha(run.report_sha256)}`)
        ),
        el(
          "button",
          {
            id: `copyShaBtn_${idx}`,
            className: copied ? "copy-sha-btn is-copied" : "copy-sha-btn",
            type: "button",
            onClick: () => {
              if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(run.report_sha256).catch(() => {});
              }
              state.copiedSha = run.report_sha256;
              state.trailOpen = true;
              render();
            }
          },
          copied ? "Copied ✓" : "Copy SHA"
        )
      );
    });

    const trailDisclosure = el(
      "details",
      {
        id: "verifiedTrailDetails",
        className: "trail-disclosure",
        open: state.trailOpen,
        onToggle: (e) => {
          state.trailOpen = Boolean(e.currentTarget.open);
        }
      },
      el(
        "summary",
        { id: "verifiedTrailSummary", className: "trail-summary" },
        el("span", {}, `Verified Build Trail (${snap.recent_runs.length} latest SHA-256 receipts)`),
        el("span", { className: "trail-chevron", "aria-hidden": "true" }, "▾")
      ),
      el("div", { className: "trail-list" }, ...trailRows)
    );

    const currentFriend =
      SWARM_FRIENDS.find((f) => f.id === state.activeFriend) || SWARM_FRIENDS[0];

    const friendsPanel = el(
      "section",
      {
        className: "friends-panel",
        "data-testid": "tandabuild-friends",
        "aria-label": "Meet the 6 Swarm Builders"
      },
      el(
        "div",
        { className: "friends-head" },
        el("h2", { className: "friends-title" }, "Meet the 6 Swarm Builders"),
        el("p", { className: "friends-sub" }, "Tap any builder to jump straight to their live Front Door & merged proof")
      ),
      el(
        "div",
        { className: "friend-pills", role: "group", "aria-label": "Select a Swarm builder" },
        ...SWARM_FRIENDS.map((f) =>
          el(
            "button",
            {
              type: "button",
              className: "friend-pill",
              "data-friend-pill": f.id,
              "aria-pressed": f.id === currentFriend.id ? "true" : "false",
              onClick: () => {
                state.activeFriend = f.id;
                render();
              }
            },
            f.name
          )
        )
      ),
      el(
        "div",
        { className: "friend-detail", id: "tandabuildFriendDetail", "aria-live": "polite" },
        el("span", { className: "friend-detail-role" }, `${currentFriend.name} · ${currentFriend.role}`),
        el("p", { className: "friend-detail-copy" }, currentFriend.mandate),
        el(
          "div",
          { className: "friend-links" },
          el("a", { className: "friend-go", href: currentFriend.doorHref }, currentFriend.doorLabel),
          el(
            "a",
            {
              className: "friend-proof",
              href: currentFriend.proofHref,
              target: "_blank",
              rel: "noopener noreferrer"
            },
            currentFriend.proofLabel
          )
        )
      )
    );

    const cta = el(
      "a",
      {
        id: "openChainProofsCta",
        className: "cta-primary",
        href: snap.proofs_url,
        target: "_blank",
        rel: "noopener noreferrer"
      },
      `Open Live Chain ${snap.chain_id} Proofs (${snap.settled_proofs} settled) ↗`
    );

    rootEl.replaceChildren(header, metrics, friendsPanel, glassPipe, trailDisclosure, cta);
  }

  async function init() {
    const [snapRes, liveRes] = await Promise.allSettled([
      fetch("./proof_snapshot.json", { cache: "no-store" }),
      fetch("/api/live", { cache: "no-store" })
    ]);
    try {
      if (snapRes.status === "fulfilled" && snapRes.value.ok) {
        const data = await snapRes.value.json();
        if (data && data.totals && Array.isArray(data.recent_runs)) {
          state.snapshot = data;
        }
      }
    } catch (_) {
      // Fall back cleanly to inline verified snapshot when opened via file://
    }
    try {
      if (liveRes.status === "fulfilled" && liveRes.value.ok) {
        const live = await liveRes.value.json();
        if (live && typeof live === "object") {
          const liveSettled = Number(live.settled_count ?? live.bills_resolved ?? live.bills_settled);
          if (Number.isFinite(liveSettled) && liveSettled > 0) {
            state.snapshot = Object.assign({}, state.snapshot, {
              chain_id: Number(live.chain_id) || state.snapshot.chain_id,
              settled_proofs: Math.max(Number(state.snapshot.settled_proofs || 0), liveSettled)
            });
          }
        }
      }
    } catch (_) {
      // Keep static snapshot count if /api/live is unreachable (e.g. file:// preview)
    }
    render();
  }

  init();
})();
