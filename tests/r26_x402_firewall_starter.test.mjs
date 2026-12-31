import test from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  V364_PINS,
  verifyInnerEip712Expiry,
  evaluateX402Firewall
} from '../starter/x402-payment-firewall.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

test('V364_PINS match exact 64-hex SHAs', () => {
  assert.match(V364_PINS.plugin_tgz_sha256, /^[0-9a-f]{64}$/);
  assert.match(V364_PINS.langgraph_tgz_sha256, /^[0-9a-f]{64}$/);
  assert.strictEqual(V364_PINS.plugin_tgz_sha256, "8a481c7713909736007259d6dcd07b770454fb671eccb3770e0a1436b016934d");
  assert.strictEqual(V364_PINS.langgraph_tgz_sha256, "7bfa4603801d12aed9339a3118db54e07b3f944d3612754fddad40fa2cb9d0c4");
});

test('verifyInnerEip712Expiry fails closed on expired inner message.exp even with future outer envelope.expiresAt', () => {
  const now = Math.floor(Date.now() / 1000);
  const result = verifyInnerEip712Expiry(
    { exp: now - 300 },
    { expiresAt: now + 3600 },
    now
  );
  assert.strictEqual(result, false);
});

test('evaluateX402Firewall returns max_safe_escrow_usdc === 0 and muted_zero_cap === true when verified_floor_bp <= 2500', async () => {
  const mockFetch = async (url, opts) => {
    return {
      ok: true,
      json: async () => ({
        result: {
          structuredContent: {
            ccclp_voice: { verified_floor_bp: 2000 },
            quarantined: false,
            degraded: false,
            effective_cap_usdc: 100
          }
        }
      })
    };
  };
  const verdict = await evaluateX402Firewall("0xTest", { fetchFn: mockFetch });
  assert.strictEqual(verdict.max_safe_escrow_usdc, 0);
  assert.strictEqual(verdict.muted_zero_cap, true);
});

test('evaluateX402Firewall returns positive cap for verified vitalik.eth mock', async () => {
  const mockFetch = async (url, opts) => {
    return {
      ok: true,
      json: async () => ({
        result: {
          structuredContent: {
            ccclp_voice: { verified_floor_bp: 5500 },
            quarantined: false,
            degraded: false,
            effective_cap_usdc: 25
          }
        }
      })
    };
  };
  const verdict = await evaluateX402Firewall("vitalik.eth", { fetchFn: mockFetch });
  assert.ok(verdict.max_safe_escrow_usdc > 0);
  assert.strictEqual(verdict.muted_zero_cap, false);
});

test('api/mcp.js contains ccclp_voice inside tandahbs_check_wallet return', () => {
  const mcpPath = path.join(__dirname, '..', 'api', 'mcp.js');
  const content = fs.readFileSync(mcpPath, 'utf-8');
  assert.ok(content.includes('ccclp_voice'));
});

test('agents.md Section 9 has 0 tandahbs_check_wallet_hygiene and 0 -> arrows', () => {
  const agentsPath = path.join(__dirname, '..', 'agents.md');
  const content = fs.readFileSync(agentsPath, 'utf-8');
  // Match "## 9." section header
  const section9Match = content.match(/##\s*9\.[\s\S]*?(?=##\s*\d+\.|\z)/);
  assert.ok(section9Match, 'Section 9 not found in agents.md');
  const section9 = section9Match[0];
  assert.ok(!section9.includes('tandahbs_check_wallet_hygiene'), 'Found forbidden string tandahbs_check_wallet_hygiene');
  assert.ok(!section9.includes('->'), 'Found forbidden arrow ->');
});
