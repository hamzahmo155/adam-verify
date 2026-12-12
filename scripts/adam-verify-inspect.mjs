#!/usr/bin/env node
/**
 * ADAM Verify Screen Inspector — Reads the live Android Accessibility UI tree
 * from ADAM Native Bridge (:8765) and prints ready-to-paste JSON QA selectors.
 *
 * Usage:
 *   node scripts/adam-verify-inspect.mjs
 *   node scripts/adam-verify-inspect.mjs --all
 *   node scripts/adam-verify-inspect.mjs --bridge http://127.0.0.1:8765
 */

import '../src/utils/inlineEnv.js';

const args = process.argv.slice(2);
const showAll = args.includes('--all');
const bridgeIdx = args.indexOf('--bridge');
const bridgeUrl = (bridgeIdx !== -1 && args[bridgeIdx + 1]
  ? args[bridgeIdx + 1]
  : (process.env.ANDROID_BRIDGE_URL || 'http://127.0.0.1:8765')).replace(/\/$/, '');
const token = process.env.ANDROID_BRIDGE_TOKEN || '';

if (!token) {
  console.error('❌ ANDROID_BRIDGE_TOKEN is required (set in .env or environment).');
  process.exit(1);
}

function suggestStep(node) {
  const shortCls = String(node.className || '').split('.').pop();
  const selector = {};
  if (node.resourceId) selector.resourceId = node.resourceId;
  else if (node.text) selector.textContains = node.text.slice(0, 40);
  else if (node.contentDescription) selector.descriptionContains = node.contentDescription.slice(0, 40);
  else selector.className = shortCls;

  if (node.editable) return { op: 'typeText', selector, text: 'VALUE_HERE' };
  if (node.clickable) return { op: 'tap', selector, waitMs: 800 };
  return { op: 'assertVisible', selector };
}

const res = await fetch(`${bridgeUrl}/screen/state`, {
  headers: { authorization: `Bearer ${token}` },
  signal: AbortSignal.timeout(8000)
});
if (!res.ok) {
  console.error(`❌ Bridge returned HTTP ${res.status}`);
  process.exit(1);
}
const state = await res.json();
if (!state.ok) {
  console.error(`❌ Screen state unavailable: ${state.error || 'UNKNOWN'}`);
  process.exit(1);
}

const nodes = (state.nodes || []).filter((n) => {
  if (!n.visible) return false;
  if (showAll) return true;
  return Boolean(n.text || n.contentDescription || n.resourceId || n.clickable || n.editable || n.scrollable);
});

console.log(`\n🔎 ADAM Verify Inspector`);
console.log(`   Package : ${state.packageName}`);
console.log(`   Window  : ${state.windowId} | Visible Nodes: ${nodes.length}/${state.nodeCount}\n`);

nodes.slice(0, 45).forEach((n, idx) => {
  const cls = String(n.className || '').split('.').pop();
  const flags = [
    n.clickable ? 'CLICK' : '',
    n.editable ? 'EDIT' : '',
    n.scrollable ? 'SCROLL' : ''
  ].filter(Boolean).join(',');
  const label = n.text || n.contentDescription || '(no text)';
  const rid = n.resourceId ? ` rid="${n.resourceId}"` : '';
  console.log(`${String(idx + 1).padStart(2, ' ')}. [${cls}]${flags ? ` (${flags})` : ''}${rid} → ${label.slice(0, 70)}`);
  if (n.clickable || n.editable || n.text || n.contentDescription) {
    console.log(`    ↳ ${JSON.stringify(suggestStep(n))}`);
  }
});
console.log('');
