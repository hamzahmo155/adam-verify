#!/usr/bin/env node
/**
 * ADAM Verify Studio CLI — Starts the local Executive Web Dashboard &
 * No-Code Visual Suite Builder on http://127.0.0.1:4100 (loopback-only).
 *
 * Usage:
 *   node scripts/adam-studio.mjs [--port 4100] [--reports reports]
 */

import '../src/utils/inlineEnv.js';
import { createStudioServer } from '../src/verify/StudioServer.js';

const args = process.argv.slice(2);
let port = Number(process.env.ADAM_STUDIO_PORT || 4100);
let reportsDir = 'reports';

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--port' && args[i + 1]) port = Number(args[++i]);
  else if (args[i] === '--reports' && args[i + 1]) reportsDir = args[++i];
}

const server = createStudioServer({ reportsDir });
server.listen(port, '127.0.0.1', () => {
  console.log(`\n🛡️  ADAM Verify Studio is live (loopback-only):`);
  console.log(`   URL     : http://127.0.0.1:${port}`);
  console.log(`   Reports : ${reportsDir}\n`);
});
