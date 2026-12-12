/**
 * Inline dependencies for zero-install startup
 */

// Minimal dotenv implementation
function parseEnv(content) {
  const lines = content.split(/\r?\n/);
  for (const line of lines) {
    const match = line.match(/^([^#=]+)=(.*)$/);
    if (match) {
      const key = match[1].trim();
      let value = match[2].trim();
      if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
        value = value.slice(1, -1);
      }
      if (!process.env[key]) process.env[key] = value;
    }
  }
}

// Load .env if exists
try {
  const fs = await import("fs");
  if (fs.existsSync(".env")) {
    parseEnv(fs.readFileSync(".env", "utf-8"));
  }
} catch {}

export { parseEnv };
