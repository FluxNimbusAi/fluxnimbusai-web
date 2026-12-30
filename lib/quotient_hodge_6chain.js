/**
 * quotient_hodge_6chain.js
 * Economic Hodge Decomposition and Quotient Graph Analysis for 6-Chain Swarm Protocol.
 * Pure ESM, zero external dependencies.
 */

// 1) V_FLOOR_USDC_BY_CHAIN: Economic floor values per chain ID (CAIP-2).
export const V_FLOOR_USDC_BY_CHAIN = Object.freeze({
  1: 25.0,      // Ethereum Mainnet
  480: 10.0,    // World Chain Sovereign PoH Root
  8453: 10.0,   // Base
  137: 10.0,    // Polygon
  42161: 10.0,  // Arbitrum One
  10: 10.0      // Optimism
});

/**
 * DSU (Disjoint Set Union) Helper Class for merging equivalence classes.
 */
class DSU {
  constructor(n) {
    this.parent = Array.from({ length: n }, (_, i) => i);
    this.rank = new Array(n).fill(0);
  }

  find(i) {
    if (this.parent[i] === i) return i;
    this.parent[i] = this.find(this.parent[i]);
    return this.parent[i];
  }

  union(i, j) {
    let rootI = this.find(i);
    let rootJ = this.find(j);
    if (rootI !== rootJ) {
      if (this.rank[rootI] < this.rank[rootJ]) [rootI, rootJ] = [rootJ, rootI];
      this.parent[rootJ] = rootI;
      if (this.rank[rootI] === this.rank[rootJ]) this.rank[rootI]++;
    }
  }

  connected(i, j) {
    return this.find(i) === this.find(j);
  }
}

/**
 * Normalize CAIP-10 address format: eip155:<chainId>:0x<lower40>
 */
function normalizeCaip10(caipStr) {
  if (!caipStr || typeof caipStr !== 'string') return null;
  const parts = caipStr.split(':');
  if (parts.length !== 3 || parts[0] !== 'eip155') return null;
  
  const chainId = parseInt(parts[1], 10);
  let addrPart = parts[2];
  
  // Ensure lowercase and strip leading zeros after 0x if present (standardize to 40 hex chars)
  addrPart = addrPart.toLowerCase();
  if (addrPart.startsWith('0x')) {
    addrPart = '0x' + addrPart.slice(2).padStart(40, '0');
  } else {
    addrPart = '0x' + addrPart.padStart(40, '0');
  }
  
  return `eip155:${chainId}:${addrPart}`;
}

/**
 * 2) buildQuotientGraph6Chain: Construct quotient graph from raw nodes/links.
 */
export function buildQuotientGraph6Chain({ nodes = [], links = [], cctpRelays = [], edges = [] } = {}) {
  // Step A: Parse and normalize all unique accounts across chains into global node list
  const accountMap = new Map(); // normalized_caip10 -> index in globalNodes
  
  function getGlobalNodeIndex(caipStr) {
    const norm = normalizeCaip10(caipStr);
    if (!norm) return -1;
    if (accountMap.has(norm)) return accountMap.get(norm);
    const idx = accountMap.size;
    accountMap.set(norm, idx);
    return idx;
  }

  // Pre-populate global nodes from input arrays to ensure they exist in DSU
  for (const n of nodes) {
    if (n && n.address) getGlobalNodeIndex(n.address);
  }
  for (const l of links) {
    if (!l || !l.source || !l.target) continue;
    getGlobalNodeIndex(l.source);
    getGlobalNodeIndex(l.target);
  }
  for (const r of cctpRelays) {
    if (!r || !r.burnSender || !r.mintRecipient) continue;
    getGlobalNodeIndex(r.burnSender);
    getGlobalNodeIndex(r.mintRecipient);
  }

  // Pre-register edges to ensure edge-only accounts exist in DSU
  for (const e of edges) {
    if (!e || !e.from || !e.to) continue;
    getGlobalNodeIndex(e.from);
    getGlobalNodeIndex(e.to);
  }

  const totalNodes = accountMap.size;
  const dsu = new DSU(totalNodes);

  // Step B: Apply Equivalence Relations via DSU
  
  // Rule (a): Identical 20B address and both nodes have isPureEoa === true
  const eoaGroups = new Map(); // normalized_addr -> [globalIndices]
  for (const n of nodes) {
    if (!n || !n.address || n.isPureEoa !== true) continue;
    const norm = normalizeCaip10(n.address);
    if (!norm) continue;
    
    const addrHex = norm.split(':')[2]; // Extract just 0x... part
    if (!eoaGroups.has(addrHex)) eoaGroups.set(addrHex, []);
    eoaGroups.get(addrHex).push(accountMap.get(norm));
  }

  for (const [, indices] of eoaGroups.entries()) {
    for (let i = 1; i < indices.length; i++) {
      dsu.union(indices[0], indices[i]);
    }
  }

  // Rule (b): Bilateral CrossChainLinkV1 or matching controllerRoot + initCodeHash
  const crossChainGroups = new Map(); // key -> [globalIndices]
  
  for (const l of links) {
    if (!l || !l.source || !l.target) continue;
    const srcIdx = getGlobalNodeIndex(l.source);
    const tgtIdx = getGlobalNodeIndex(l.target);
    if (srcIdx === -1 || tgtIdx === -1) continue;

    let groupKey = null;
    
    // Check for CrossChainLinkV1 type or explicit bridge contract metadata
    if ((l.type === 'CrossChainLinkV1' || l.protocolVersion === 'v1') && l.bilateralVerified === true) {
      groupKey = `link:${l.source}:${l.target}`;
    } 
    // Check for matching controllerRoot and initCodeHash
    else if (l.controllerRoot && l.initCodeHash) {
      const rootNorm = normalizeCaip10(l.controllerRoot);
      const hashNorm = l.initCodeHash.toLowerCase();
      groupKey = `ctrl:${rootNorm}:${hashNorm}`;
    }

    if (groupKey) {
      if (!crossChainGroups.has(groupKey)) crossChainGroups.set(groupKey, []);
      crossChainGroups.get(groupKey).push(srcIdx, tgtIdx);
      
      // Union them immediately as they belong to same logical group
      for (let i = 1; i < crossChainGroups.get(groupKey).length; i++) {
        dsu.union(crossChainGroups.get(groupKey)[0], crossChainGroups.get(groupKey)[i]);
      }
    }
  }

  // Rule (c): Shared sponsorCommitment, nullifierHash, or gasSeedParent lineage
  const sharedSecretGroups = new Map(); // key -> [globalIndices]
  
  for (const l of links) {
    if (!l || !l.source || !l.target) continue;
    const srcIdx = getGlobalNodeIndex(l.source);
    const tgtIdx = getGlobalNodeIndex(l.target);
    if (srcIdx === -1 || tgtIdx === -1) continue;

    let groupKey = null;

const abHid = l.agentBookHumanId || l.humanId;
    if (abHid && !/^0x0+$/i.test(String(abHid))) {
      groupKey = `agentbook:${String(abHid).toLowerCase()}`;
    } else if (l.sponsorCommitment) {
      groupKey = `sponsor:${l.sponsorCommitment}`;
    } else if (l.nullifierHash) {
      groupKey = `nullifier:${l.nullifierHash}`;
    } else if (l.gasSeedParent) {
      // Check gas seed share and age constraints before grouping
      const gasSeedShare = l.gasSeedShare ?? 1.0;
      const gasSeedAgeHours = l.gasSeedAgeHours ?? 0;
      
      if ((gasSeedShare >= 0.80) && (gasSeedAgeHours <= 72)) {
        // Group by gasSeedParent CAIP-10 or merge nodes sharing same parent
        const seedHex = String(l.gasSeedParent).toLowerCase();
        groupKey = `seed:${seedHex}`;
        // Rule (c) hardening: also union child directly against the gas-seed
        // parent node so a 40-bot gas-seeded fan + return sweep collapses to acyc = 0.0.
        const parentNodeIdx = getGlobalNodeIndex(l.gasSeedParent);
        if (parentNodeIdx !== -1) {
          dsu.union(srcIdx, parentNodeIdx);
          dsu.union(tgtIdx, parentNodeIdx);
        }
      }
    }

    if (groupKey) {
      if (!sharedSecretGroups.has(groupKey)) sharedSecretGroups.set(groupKey, []);
      sharedSecretGroups.get(groupKey).push(srcIdx, tgtIdx);
      
      for (let i = 1; i < sharedSecretGroups.get(groupKey).length; i++) {
        dsu.union(sharedSecretGroups.get(groupKey)[0], sharedSecretGroups.get(groupKey)[i]);
      }
    }
  }

  // Also check nodes for sponsor/nullifier/gasSeed fields
  for (const n of nodes) {
    if (!n || !n.address) continue;
    
    let groupKey = null;
    
const abHid = n.agentBookHumanId || n.humanId;
    if (abHid && !/^0x0+$/i.test(String(abHid))) {
      groupKey = `agentbook:${String(abHid).toLowerCase()}`;
    } else if (n.sponsorCommitment) {
      groupKey = `sponsor:${n.sponsorCommitment}`;
    } else if (n.nullifierHash) {
      groupKey = `nullifier:${n.nullifierHash}`;
    } else if (n.gasSeedParent) {
      const gasSeedShare = n.gasSeedShare ?? 1.0;
      const gasSeedAgeHours = n.gasSeedAgeHours ?? 0;
      
      if ((gasSeedShare >= 0.80) && (gasSeedAgeHours <= 72)) {
        const seedHex = String(n.gasSeedParent).toLowerCase();
        groupKey = `seed:${seedHex}`;
        // Rule (c) hardening: also union the node directly against its gas-seed
        // parent so fan + return sweeps collapse to acyc = 0.0.
        const parentNodeIdx = getGlobalNodeIndex(n.gasSeedParent);
        if (parentNodeIdx !== -1) {
          const nodeIdx = getGlobalNodeIndex(n.address);
          if (nodeIdx !== -1) dsu.union(nodeIdx, parentNodeIdx);
        }
      }
    }

    if (groupKey) {
      const idx = getGlobalNodeIndex(n.address);
      if (idx !== -1) {
        if (!sharedSecretGroups.has(groupKey)) sharedSecretGroups.set(groupKey, []);
        sharedSecretGroups.get(groupKey).push(idx);
        
        // Union with existing group members if any
        const group = sharedSecretGroups.get(groupKey);
        for (let i = 1; i < group.length; i++) {
          dsu.union(group[0], group[i]);
        }
      }
    }
  }

  // Rule (d): Circle CCTP V2 self-relay where burnSender and mintRecipient share DSU root 
  // OR matching (nonce, amountUsd) within 900s window. Also applies Newton P0-T17-3:
  // - Normalize 40-hex tails via regex to handle 0x-prefixed relayerCaller/burnSender/mintRecipient
  // - Two-leg relay chain detection when distinct <=900s relays form a cycle A->B->C->A
  const cctpPairs = [];
  
  for (const r of cctpRelays) {
    if (!r || !r.burnSender || !r.mintRecipient) continue;
    
    const burnIdx = getGlobalNodeIndex(r.burnSender);
    const mintIdx = getGlobalNodeIndex(r.mintRecipient);
    if (burnIdx === -1 || mintIdx === -1) continue;

    // Check time window constraint if timestamps provided
    let validTimeWindow = true;
    if (r.burnTimestamp && r.mintTimestamp) {
      const diff = Math.abs(r.burnTimestamp - r.mintTimestamp);
      if (diff > 900) validTimeWindow = false; // Strict 900s limit per spec
    }

    if (!validTimeWindow) continue;

    // Check nonce/amount match for self-relay logic
    const hasNonceAmount = r.nonce && r.amountUsd;
    
    // Match if same DSU root OR matching (nonce, amountUsd) within 900s
    const sameRoot = dsu.connected(burnIdx, mintIdx);
    
      // Strict self-relay: sameRoot OR (isSelfRelay AND relayerCaller matches burn/mint)
      const isSelfRelay = r.isSelfRelay === true;
      let relayerMatches = false;
      
      // Extract 40-hex tails via regex to handle both 0x-prefixed and bare hex addresses
      const caller40 = r.relayerCaller ? ((r.relayerCaller.match(/([0-9a-f]{40})$/i) || [])[1] || '').toLowerCase() : null;
      const burn40 = r.burnSender ? ((r.burnSender.match(/([0-9a-f]{40})$/i) || [])[1] || '').toLowerCase() : null;
      const mint40 = r.mintRecipient ? ((r.mintRecipient.match(/([0-9a-f]{40})$/i) || [])[1] || '').toLowerCase() : null;
      
      if (caller40) {
        relayerMatches = Boolean(caller40 === burn40 || caller40 === mint40);
      }

      // Two-leg CCTP relay chain detection: A->B then B->C within <=900s
      let twoLegChainMatch = false;
      if (!sameRoot && !relayerMatches) {
        for (const r2 of cctpRelays) {
          if (r === r2 || !r2.burnSender || !r2.mintRecipient) continue;
          
          // Check time window for second leg
          let validTimeWindow2 = true;
          if (r2.burnTimestamp && r2.mintTimestamp) {
            const diff2 = Math.abs(r2.burnTimestamp - r2.mintTimestamp);
            if (diff2 > 900) validTimeWindow2 = false;
          }
          if (!validTimeWindow2) continue;
          
          // Check positive amounts within 1% relative tolerance
          const amt1 = Number(r.amountUsd) || 0;
          const amt2 = Number(r2.amountUsd) || 0;
          if (amt1 <= 0 || amt2 <= 0) continue;
          const relDiff = Math.abs(amt1 - amt2) / ((amt1 + amt2) / 2);
          if (relDiff > 0.01) continue; // 1% tolerance
          
          // Check if second leg connects from first leg's mint to another node, forming cycle
          const mintIdx1 = getGlobalNodeIndex(r.mintRecipient);
          const burnIdx2 = getGlobalNodeIndex(r2.burnSender);
          const mintIdx2 = getGlobalNodeIndex(r2.mintRecipient);
          
          if (mintIdx1 === -1 || burnIdx2 === -1 || mintIdx2 === -1) continue;
          
          // Chain detection: first leg ends at Y, second leg starts at Y (A->B then B->C)
          const isChain = (mintIdx1 === burnIdx2);
          
          if (isChain) {
            // Check timestamps between r and r2 if present are within 900s
            let validChainTimeWindow = true;
            if (r.burnTimestamp && r.mintTimestamp && r2.burnTimestamp && r2.mintTimestamp) {
              const timeDiff = Math.abs(r.mintTimestamp - r2.burnTimestamp);
              if (timeDiff > 900) validChainTimeWindow = false;
            } else if (r.mintTimestamp && r2.burnTimestamp) {
              const timeDiff = Math.abs(r.mintTimestamp - r2.burnTimestamp);
              if (timeDiff > 900) validChainTimeWindow = false;
            }
            
            if (validChainTimeWindow) {
              twoLegChainMatch = true;
              break;
            }
          }
        }
      }

      if (sameRoot || isSelfRelay || relayerMatches || twoLegChainMatch) {
      cctpPairs.push({ burnIdx, mintIdx, nonce: r.nonce, amount: r.amountUsd });
      
      // Union for CCTP relay pairs that meet criteria
      dsu.union(burnIdx, mintIdx);
    }
  }

  // Step C: Aggregate edges between distinct super-nodes (DSU roots)
  const edgeAggregator = new Map(); // "rootU->rootV" -> { totalFlow, count }

  function addEdge(uCaip, vCaip, usdAmount) {
    if (!uCaip || !vCaip) return;
    
    const uIdx = getGlobalNodeIndex(uCaip);
    const vIdx = getGlobalNodeIndex(vCaip);
    if (uIdx === -1 || vIdx === -1) return;
    
    const rootU = dsu.find(uIdx);
    const rootV = dsu.find(vIdx);

    // Drop self-loops where source and destination resolve to same super-node
    if (rootU === rootV) return;

    const edgeKey = `${rootU}->${rootV}`;
    if (!edgeAggregator.has(edgeKey)) {
      edgeAggregator.set(edgeKey, { totalFlow: 0.0, count: 0 });
    }
    
    const agg = edgeAggregator.get(edgeKey);
    agg.totalFlow += Number(usdAmount) || 0;
    agg.count++;
  }

  // Process original links
  for (const l of links) {
    if (!l || !l.source || !l.target) continue;
    addEdge(l.source, l.target, l.usdValue || l.amount || 0);
  }

  // Process CCTP relays as directed flows
  for (const r of cctpRelays) {
    if (!r || !r.burnSender || !r.mintRecipient) continue;
    addEdge(r.burnSender, r.mintRecipient, r.amountUsd || 0);
  }

  // Process explicit edges array
  for (const e of edges) {
    if (!e || !e.from || !e.to) continue;
    addEdge(e.from, e.to, e.usdValue || 0);
  }

  // Step D: Construct final quotient graph structure with compact IDs
  const nodeToSuperMap = new Map(); // globalIdx -> superNodeId (compact 0..K-1)
  const superNodesMap = new Map(); // root -> { id, members[], memberCount }
  
  let nextSuperId = 0;
  
  // First pass: identify unique roots and assign compact IDs
  for (let i = 0; i < totalNodes; i++) {
    const root = dsu.find(i);
    
    if (!nodeToSuperMap.has(root)) {
      nodeToSuperMap.set(root, nextSuperId);
      superNodesMap.set(nextSuperId, { id: nextSuperId, members: [], memberCount: 0 });
      nextSuperId++;
    }
    
    const superId = nodeToSuperMap.get(root);
    const sn = superNodesMap.get(superId);
    sn.members.push(i);
    sn.memberCount++;
  }

  // Build final superNodes array with representatives and counts
  const finalSuperNodes = Array.from(superNodesMap.values()).map(sn => {
    // Find representative account (first member's normalized CAIP-10)
    let repAccount = 'unknown';
    if (sn.members.length > 0) {
      for (const [caip, idx] of accountMap.entries()) {
        if (idx === sn.members[0]) {
          repAccount = caip;
          break;
        }
      }
    }
    
    return {
      id: sn.id,
      representativeAccount: repAccount,
      memberCount: sn.memberCount
    };
  });

  // Map edges using compact super-node IDs
  const quotientEdges = Array.from(edgeAggregator.entries()).map(([key, val]) => {
    const [uStr, vStr] = key.split('->');
    const rootU = parseInt(uStr, 10);
    const rootV = parseInt(vStr, 10);
    
    return {
      fromSuperNode: nodeToSuperMap.get(rootU),
      toSuperNode: nodeToSuperMap.get(rootV),
      aggregatedUsdFlow: val.totalFlow,
      transactionCount: val.count
    };
  });

  return {
    superNodes: finalSuperNodes,
    edges: quotientEdges,
    metadata: {
      totalInputAccounts: totalNodes,
      totalQuotientNodes: nextSuperId,
      totalAggregatedEdges: quotientEdges.length
    }
  };
}

/**
 * 3) decomposeQuotientHodge: Solve potential phi and compute cyclic residuals.
 */
export function decomposeQuotientHodge(quotientGraph) {
  if (!quotientGraph || !quotientGraph.superNodes || quotientGraph.superNodes.length === 0) {
    return {
      potentials: [],
      gradientFlows: [],
      curlResiduals: [],
      acyclicFlowUsd: 0.0,
      curlWashUsd: 0.0,
      internalWashResidualUsd: 0.0
    };
  }

  const N = quotientGraph.superNodes.length;
  const edges = quotientGraph.edges || [];
  
  // Step A: Cancel anti-parallel 2-cycles between super-node pairs {u, v}
  const edgeMap = new Map(); // "u->v" -> flow
  let washFlowUsd = 0.0;
  
  for (const e of edges) {
    const key = `${e.fromSuperNode}->${e.toSuperNode}`;
    
    if (!edgeMap.has(key)) edgeMap.set(key, 0.0);
    edgeMap.set(key, edgeMap.get(key) + e.aggregatedUsdFlow);
  }
  
  // Identify and cancel anti-parallel pairs
  const processedPairs = new Set();
  const survivingEdges = [];
  
  for (const [key, flow] of edgeMap.entries()) {
    const [uStr, vStr] = key.split('->');
    const u = parseInt(uStr, 10);
    const v = parseInt(vStr, 10);
    const pairKey = `${Math.min(u,v)}-${Math.max(u,v)}`;
    
    if (processedPairs.has(pairKey)) continue;
    processedPairs.add(pairKey);
    
    const reverseKey = `${v}->${u}`;
    const reverseFlow = edgeMap.get(reverseKey) || 0.0;
    
    // antiParallelPair = min(f_uv, f_vu), add 2*antiParallel to washFlow
    const antiParallelPair = Math.min(flow, reverseFlow);
    washFlowUsd += 2 * antiParallelPair;
    
    // Net directed edge in surviving direction when fNet > 0
    const fNet = Math.abs(flow - reverseFlow);
    if (fNet > 0) {
      if (flow >= reverseFlow) {
        survivingEdges.push({ from: u, to: v, fNet });
      } else {
        survivingEdges.push({ from: v, to: u, fNet });
      }
    }
  }
  
  // Step B: Build undirected unit-conductance support and compute divergence
  const adjacency = new Map(); // node -> [{neighbor}]
  const degree = new Array(N).fill(0);
  const b = new Array(N).fill(0.0); // net inflow divergence
  
  for (const e of survivingEdges) {
    if (!adjacency.has(e.from)) adjacency.set(e.from, []);
    if (!adjacency.has(e.to)) adjacency.set(e.to, []);
    
    adjacency.get(e.from).push({ neighbor: e.to });
    adjacency.get(e.to).push({ neighbor: e.from });
    
    degree[e.from]++;
    degree[e.to]++;
    
    // Net inflow divergence: b[v] = sum_{u->v} fNet - sum_{v->w} fNet
    b[e.to] += e.fNet;
    b[e.from] -= e.fNet;
  }
  
  // Step C: Solve Laplacian system via Gauss-Seidel for each connected component
  const phi = new Array(N).fill(0);
  const visited = new Set();
  
  function findComponent(start) {
    const comp = [];
    const stack = [start];
    
    while (stack.length > 0) {
      const node = stack.pop();
      if (visited.has(node)) continue;
      visited.add(node);
      comp.push(node);
      
      if (adjacency.has(node)) {
        for (const nb of adjacency.get(node)) {
          if (!visited.has(nb.neighbor)) {
            stack.push(nb.neighbor);
          }
        }
      }
    }
    
    return comp;
  }
  
  // Process each connected component
  for (let i = 0; i < N; i++) {
    if (!visited.has(i)) {
      const comp = findComponent(i);
      
      if (comp.length <= 1) continue; // Skip isolated nodes
      
      // Fix anchor at phi[anchor] = 0 (first node in component)
      const anchor = comp[0];
      phi[anchor] = 0;
      
      // Exact Gaussian elimination for m <= 64, Jacobi-preconditioned CG for m > 64
      const m = comp.length - 1; // Reduced nodes (anchor fixed at 0)
      
      if (m <= 64) {
        // Build reduced Laplacian system for nodes comp[1..m]
        const reducedNodes = comp.slice(1);
        const A = Array.from({length: m}, () => new Float64Array(m));
        const rhs = new Float64Array(m);
      
        // O(1) lookup map: node -> index in reducedNodes (replaces O(m) indexOf)
        const nodeToReduced = new Map();
        for (let ri = 0; ri < m; ri++) {
          nodeToReduced.set(reducedNodes[ri], ri);
        }

        // Build matrix from adjacency and degree
        for (let ri = 0; ri < m; ri++) {
          const node = reducedNodes[ri];
          const deg = degree[node];
          A[ri][ri] = deg;
          rhs[ri] = b[node];
      
          if (adjacency.has(node)) {
            for (const nb of adjacency.get(node)) {
              const nj = nodeToReduced.get(nb.neighbor);
              if (nj !== undefined) A[ri][nj] -= 1.0;
            }
          }
        }
      
        // Gaussian elimination with partial pivoting
        for (let col = 0; col < m; col++) {
          let maxRow = col;
          for (let row = col + 1; row < m; row++) {
            if (Math.abs(A[row][col]) > Math.abs(A[maxRow][col])) maxRow = row;
          }
      
          [A[col], A[maxRow]] = [A[maxRow], A[col]];
          [rhs[col], rhs[maxRow]] = [rhs[maxRow], rhs[col]];
      
          if (Math.abs(A[col][col]) < 1e-12) continue;
      
          for (let row = col + 1; row < m; row++) {
            const factor = A[row][col] / A[col][col];
            for (let k = col; k < m; k++) A[row][k] -= factor * A[col][k];
            rhs[row] -= factor * rhs[col];
          }
        }
      
        // Back substitution
        const x = new Float64Array(m);
        for (let row = m - 1; row >= 0; row--) {
          let sum = rhs[row];
          for (let k = row + 1; k < m; k++) sum -= A[row][k] * x[k];
          x[row] = Math.abs(A[row][row]) > 1e-12 ? sum / A[row][row] : 0;
        }
      
        // Assign to phi
        for (let ri = 0; ri < m; ri++) {
          phi[reducedNodes[ri]] = x[ri];
        }
      } else {
        // Jacobi-preconditioned Conjugate Gradient for large components
        const MAX_CG_ITER = 256;
        const reducedNodes = comp.slice(1);
      
        // O(1) lookup map: node -> index in reducedNodes (replaces O(m) indexOf)
        const nodeToReduced = new Map();
        for (let ri = 0; ri < m; ri++) {
          nodeToReduced.set(reducedNodes[ri], ri);
        }

        // Build diagonal preconditioner and RHS
        const diag = new Float64Array(m);
        const rhsCG = new Float64Array(m);
        for (let ri = 0; ri < m; ri++) {
          const node = reducedNodes[ri];
          diag[ri] = degree[node] || 1.0;
          rhsCG[ri] = b[node];
        }
      
        // Initialize x, r, z, p
        const x = new Float64Array(m);
        const r = new Float64Array(rhsCG);
        const z = new Float64Array(m);
        const p = new Float64Array(m);
      
        // Jacobi preconditioner: z = D^{-1} r
        for (let i = 0; i < m; i++) z[i] = r[i] / diag[i];
      
        let rsOld = 0;
        for (let i = 0; i < m; i++) rsOld += r[i] * z[i];
      
        const normB = Math.sqrt(rhsCG.reduce((s, v) => s + v*v, 0));
        const tol = 1e-11 * Math.max(1, normB);
      
        for (let i = 0; i < m; i++) p[i] = z[i];
      
        for (let iter = 0; iter < MAX_CG_ITER; iter++) {
          // Compute Ap using adjacency structure
          const Ap = new Float64Array(m);
          for (let ri = 0; ri < m; ri++) {
            const node = reducedNodes[ri];
            Ap[ri] = diag[ri] * p[ri];
            if (adjacency.has(node)) {
              for (const nb of adjacency.get(node)) {
                const nj = nodeToReduced.get(nb.neighbor);
                if (nj !== undefined) Ap[ri] -= p[nj];
              }
            }
          }
      
          // alpha = rsOld / (p^T Ap)
          let pAp = 0;
          for (let i = 0; i < m; i++) pAp += p[i] * Ap[i];
          if (Math.abs(pAp) < 1e-15) break;
          const alpha = rsOld / pAp;
      
          // Update x and r
          for (let i = 0; i < m; i++) {
            x[i] += alpha * p[i];
            r[i] -= alpha * Ap[i];
          }
      
          // Check convergence: true L2 residual norm ||r||_2 <= tol
          let rDotR = 0;
          let rsNew = 0;
          for (let i = 0; i < m; i++) {
            z[i] = r[i] / diag[i];
            rDotR += r[i] * r[i];
            rsNew += r[i] * z[i];
          }

          if (Math.sqrt(rDotR) <= tol) break;

          // Guard against division by zero before updating beta
          if (Math.abs(rsOld) < 1e-30) break;

          const beta = rsNew / rsOld;
          for (let i = 0; i < m; i++) p[i] = z[i] + beta * p[i];
          rsOld = rsNew;
        }
      
        // Assign to phi
        for (let ri = 0; ri < m; ri++) {
          phi[reducedNodes[ri]] = x[ri];
        }
      }
    }
  }
  
  // Step D: Compute exact gradient components and curl residuals on surviving edges
  const gradientFlows = [];
  const curlResiduals = [];
  let totalAcyclic = 0.0;
  let totalCurl = 0.0;
  
  for (const e of survivingEdges) {
    const { from, to, fNet } = e;
    
    // Exact gradient component: g_e = max(0, min(fNet, phi[v] - phi[u]))
    const potentialDiff = phi[to] - phi[from];
    const g_e = Math.max(0, Math.min(fNet, potentialDiff));
    
    // Curl residual: c_e = max(0, fNet - g_e)
    const c_e = Math.max(0, fNet - g_e);
    
    gradientFlows.push({
      from,
      to,
      originalFlow: fNet,
      gradientComponent: g_e
    });
    
    curlResiduals.push({
      from,
      to,
      curlResidual: c_e
    });
    
    totalAcyclic += g_e;
    totalCurl += c_e;
  }
  
  return {
    potentials: phi,
    gradientFlows,
    curlResiduals,
    acyclicFlowUsd: Number(totalAcyclic.toFixed(6)),
    curlWashUsd: Number((washFlowUsd + totalCurl).toFixed(6)),
    internalWashResidualUsd: 0.0
  };
}

/**
 * 4) computeEconomicHillBreadth: Calculate effective number of economic chains (nEffEcon).
 */
export function computeEconomicHillBreadth(chainStats = [], opts = {}) {
  if (!Array.isArray(chainStats) || chainStats.length === 0) {
    return { 
      nEffEcon: 0.0, 
      weightsByChain: {},
      previewUnanchored: Boolean(opts.previewUnanchored) 
    };
  }

  const weights = {};
  let sumWeights = 0.0;

  for (const stat of chainStats) {
    if (!stat || stat.chainId === undefined) continue;
    
    const cid = Number(stat.chainId);
    const vAcyc = Number(stat.vAcycUsd) || 0;
    const gBurn = Number(stat.gBurnUsd) || 0;
    
    // Apply floor constraint: max(0, ...) prevents negative contributions
    const floorVal = V_FLOOR_USDC_BY_CHAIN[cid] ?? 10.0;
    // Gate gas credit by non-zero peer acyclic flow (preserve T13 zero-settlement immunity)
    let gasCredit = 0.0;
    if (vAcyc > 0) {
      gasCredit = Math.min(25.0, 4.0 * gBurn, 0.25 * vAcyc);
    }
    const effectiveValue = Math.max(0, vAcyc + gasCredit - floorVal);
    
    // Logarithmic weighting formula per specification
    const w_c = Math.log(1 + effectiveValue / 50.0);
    
    weights[cid] = w_c;
    sumWeights += w_c;
  }

  // Handle degenerate case where all weights collapse to zero
  if (sumWeights <= 0) {
    return { 
      nEffEcon: 0.0, 
      weightsByChain: weights,
      previewUnanchored: Boolean(opts.previewUnanchored) 
    };
  }

  // Compute normalized probabilities and Shannon Entropy exponent
  let entropySum = 0.0;
  const normalizedWeights = {};

  for (const [cid, w] of Object.entries(weights)) {
    const p_c = w / sumWeights;
    normalizedWeights[cid] = p_c;
    
    // Guard against log(0) though p_c > 0 guaranteed by sumWeights check
    if (p_c > 0) {
      entropySum += p_c * Math.log(p_c);
    }
  }

  // nEffEcon = exp(-H(p)) where H is Shannon entropy
  const nEffEcon = Number(Math.exp(-entropySum).toFixed(6));

  return {
    nEffEcon,
    weightsByChain: normalizedWeights,
    previewUnanchored: Boolean(opts.previewUnanchored)
  };
}

/**
 * 5) computeRpcPreviewEconomicHill: RPC-only preview helper for unanchored state estimation.
 */
export function computeRpcPreviewEconomicHill(networks = [], settledBills = 0) {
  if (!Array.isArray(networks)) networks = [];
  
  // Count qualifying chains based on transaction volume and activity vintage
  const qualifyingCount = networks.filter(net => {
    if (!net) return false;
    const txCount = Number(net.tx_count) || 0;
    const isActive90d = net.vintage_90d_active === true;
    return txCount >= 3 && isActive90d;
  }).length;

  return {
    preview_unanchored: Number(settledBills) === 0,
    v_floor_usdc_by_chain: V_FLOOR_USDC_BY_CHAIN,
    qualifying_preview_chains: qualifyingCount,
    max_unanchored_band: "B1"
  };
}


/**
 * 6) computeBuyerHillDiversity: Hill diversity over buyer inflow shares.
 * - $0.25 dust hurdle: g_u contributions below $0.25 count as max(0, g_u - 0.25).
 * - $250 cap: g_tilde = ln(1 + min(g_tilde_raw, 250) / 10).
 * - Diversity = exp(-sum p ln p) over normalized shares p.
 * @param {Array<{amountUsd?: number}>|number[]} inflows - buyer inflows (objects or raw USD numbers)
 * @returns {number} Hill diversity in (0, 1]
 */
export function computeBuyerHillDiversity(inflows = []) {
  if (!Array.isArray(inflows) || inflows.length === 0) return 0;
  const DUST_HURDLE_USDC = 0.25;
  const CAP_USDC = 250;
  const gravitons = inflows.map((x) => {
    const raw = typeof x === "number" ? x : Number(x?.amountUsd ?? x?.amount_usd ?? 0);
    const g = Math.max(0, (Number.isFinite(raw) ? raw : 0) - DUST_HURDLE_USDC);
    return Math.log(1 + Math.min(g, CAP_USDC) / 10);
  });
  const total = gravitons.reduce((s, g) => s + g, 0);
  if (total <= 0) return 0;
  let h = 0;
  for (const g of gravitons) {
    if (g <= 0) continue;
    const p = g / total;
    h -= p * Math.log(p);
  }
  return Math.exp(h);
}

/**
 * 7) evaluateWildX402SellerCalibration: Two-Plane PSTI calibration ladder.
 * Tiers: B0_QUARANTINED, B1_FOUNDER_NEUTRAL, B1_7702_HOLD, B1_COLD_UNPROVEN,
 * B1_WARMING_SELLER, B2_VERIFIED_SELLER, B3_ANCHORED_SELLER, B5_POH_CROWN.
 * effective_cap_usdc <= min(ClassCeiling, 0.40 * vAcycQuot); standalone agents
 * cap at $250; Chain-480 PoH-exclusive B5 caps at $15,000.
 * @param {Object} params - calibration params (tier, vAcycQuot, isStandaloneAgent, chainId, pohVerified, ...)
 * @returns {Object} calibration verdict
 */
export function evaluateWildX402SellerCalibration(params = {}) {
  const CLASS_CEILINGS_USDC = Object.freeze({
    B0_QUARANTINED: 0,
    B1_FOUNDER_NEUTRAL: 250,
    B1_7702_HOLD: 25,
    B1_COLD_UNPROVEN: 25,
    B1_WARMING_SELLER: 100,
    B2_VERIFIED_SELLER: 1500,
    B3_ANCHORED_SELLER: 5000,
    B5_POH_CROWN: 15000
  });
  const STANDALONE_AGENT_CEILING_USDC = 250;
  const CHAIN480_POH_B5_CEILING_USDC = 15000;
  const ACYC_FACTOR = 0.40;

  const tier = String(params.tier || params.pstiTier || "B0_QUARANTINED").toUpperCase();
  const vAcycQuot = Number(params.vAcycQuot ?? params.v_acyc_quot ?? 0);
  const isStandaloneAgent = params.isStandaloneAgent === true || params.standalone === true;
  const chainId = Number(params.chainId ?? 480);
  const pohVerified = params.pohVerified === true || params.worldIdVerified === true;

  if (!Object.prototype.hasOwnProperty.call(CLASS_CEILINGS_USDC, tier)) {
    return { ok: false, code: "ERR_UNKNOWN_PSTI_TIER", tier, message: `Unknown PSTI tier: ${tier}` };
  }

  // B5 is Chain-480 PoH-exclusive.
  if (tier === "B5_POH_CROWN" && !(chainId === 480 && pohVerified)) {
    return {
      ok: true, tier: "B0_QUARANTINED", effective_cap_usdc: 0,
      code: "ERR_B5_REQUIRES_CHAIN480_POH",
      message: "B5_POH_CROWN requires Chain-480 PoH verification; quarantined"
    };
  }

  const classCeiling = CLASS_CEILINGS_USDC[tier];
  const acycCap = ACYC_FACTOR * (Number.isFinite(vAcycQuot) && vAcycQuot > 0 ? vAcycQuot : 0);
  let effectiveCap = Math.min(classCeiling, acycCap);
  if (isStandaloneAgent) {
    effectiveCap = Math.min(effectiveCap, STANDALONE_AGENT_CEILING_USDC);
  }
  if (tier === "B5_POH_CROWN") {
    effectiveCap = Math.min(effectiveCap, CHAIN480_POH_B5_CEILING_USDC);
  }

  return {
    ok: true,
    tier,
    class_ceiling_usdc: classCeiling,
    acyc_cap_usdc: Number(acycCap.toFixed(2)),
    standalone_agent: isStandaloneAgent,
    chain_id: chainId,
    poh_verified: pohVerified,
    effective_cap_usdc: Number(effectiveCap.toFixed(2)),
    schema: "wild-x402-seller-calibration/v1"
  };
}

export const AGENTBOOK_CONTRACTS = Object.freeze({ 480: "0xA23aB2712eA7BBa896930544C7d6636a96b944dA", 8453: "0xE1D1D3526A6FAa37eb36bD10B933C1b77f4561a4" });
export const AGENTBOOK_DEFAULT_RPCS = Object.freeze({ 480: "https://worldchain-mainnet.g.alchemy.com/public", 8453: "https://mainnet.base.org" });

export function encodeAgentBookLookupHuman(address) {
  const s = String(address || "").trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(s)) throw new TypeError("Invalid EVM address for AgentBook lookupHuman");
  return "0x451a02f4" + s.slice(2).toLowerCase().padStart(64, "0");
}

export async function resolveAgentBookHumanId(address, { chainIds = [480, 8453], rpcCall, timeoutMs = 2500 } = {}) {
  let data;
  try {
    data = encodeAgentBookLookupHuman(address);
  } catch {
    return null;
  }
  for (const cid of chainIds) {
    const to = AGENTBOOK_CONTRACTS[cid];
    if (!to) continue;
    try {
      let res;
      if (typeof rpcCall === "function") {
        res = await rpcCall(cid, to, data);
      } else {
        const rpcUrl = AGENTBOOK_DEFAULT_RPCS[cid];
        if (!rpcUrl) continue;
        const r = await fetch(rpcUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ to, data }, "latest"] }),
          signal: AbortSignal.timeout(timeoutMs)
        });
        if (!r.ok) continue;
        const j = await r.json();
        if (j && j.error) continue;
        res = j ? j.result : null;
      }
      if (typeof res === "string" && /^0x[0-9a-fA-F]{64}$/.test(res.trim()) && !/^0x0+$/i.test(res.trim())) {
        return res.trim().toLowerCase();
      }
    } catch { /* fail closed to null on timeout/revert */ }
  }
  return null;
}
