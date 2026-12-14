/**
 * SafeAdb — Strict input validation & POSIX shell escaping for ADB commands.
 *
 * `execFileSync('adb', ['shell', cmd])` avoids a local shell, but ADB executes `cmd`
 * inside `/system/bin/sh` on the target Android device. All package names, device paths,
 * and ADB serials MUST pass strict allowlist validation before reaching `adb shell`.
 */

const PACKAGE_NAME_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/;
const DEVICE_PATH_RE = /^\/[A-Za-z0-9._/~=@+-]+$/;
const SERIAL_RE = /^[A-Za-z0-9._:-]{1,128}$/;

export function assertValidPackageName(packageName) {
  const pkg = String(packageName ?? '').trim();
  if (!pkg || pkg.length > 200 || !PACKAGE_NAME_RE.test(pkg)) {
    throw new Error(`INVALID_PACKAGE_NAME: ${pkg.slice(0, 64)}`);
  }
  return pkg;
}

export function assertSafeDevicePath(devicePath) {
  const p = String(devicePath ?? '').trim();
  if (!p || p.length > 512 || p.includes('..') || !DEVICE_PATH_RE.test(p)) {
    throw new Error(`INVALID_DEVICE_PATH: ${p.slice(0, 64)}`);
  }
  return p;
}

export function assertValidDeviceSerial(serial) {
  const s = String(serial ?? '').trim();
  if (!s || !SERIAL_RE.test(s)) {
    throw new Error(`INVALID_DEVICE_SERIAL: ${s.slice(0, 64)}`);
  }
  return s;
}

/**
 * POSIX single-quote wrapper as defense-in-depth after allowlist validation.
 */
export function shellSingleQuote(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}
