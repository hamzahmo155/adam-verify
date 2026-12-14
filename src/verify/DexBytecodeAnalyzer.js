/**
 * DexBytecodeAnalyzer — pure Node.js Dalvik bytecode analysis (zero dependencies).
 *
 * Parses DEX class_defs / class_data / code_items / static_values / field_ids, decodes the Dalvik
 * instruction stream, and performs conservative forward constant/taint propagation:
 *   1. Pass 0 (DEX-wide): collects compile-time constant fields from `static_values`, `<clinit>`,
 *      and `<init>` (handling outer/inner classes & Kotlin companion objects) plus 1-hop parameter
 *      sink summaries for `SecretKeySpec` helper methods.
 *   2. Pass 1 (per method): verifies argument values (e.g. `setAllowFileAccessFromFileURLs(true)`
 *      vs `(false)`, `Cipher.getInstance("AES/ECB/...")`, constant keys into `SecretKeySpec` directly
 *      or via a 1-hop helper, sensitive field/object logging, dynamic `Runtime.exec(String)`, etc.).
 *   3. Class-origin attribution separates `app` code from bundled `library` SDKs.
 *
 * Documented limitations:
 *   - Intra-procedural + DEX-wide constant fields + 1-hop same-DEX key helper summaries.
 *   - Register state is conservatively cleared at branch targets; catch handlers are not modeled.
 *   - No array-element or multi-hop inter-procedural data flow.
 *   - Framework API names survive R8/ProGuard; class-origin attribution relies on `appPackage` +
 *     known library prefixes.
 */

const MAX_INSNS_PER_METHOD = 120000;

const OP_LEN = (() => {
  const t = new Uint8Array(256).fill(1);
  const set = (from, to, len) => { for (let i = from; i <= to; i++) t[i] = len; };
  set(0x02, 0x02, 2); set(0x03, 0x03, 3); set(0x05, 0x05, 2); set(0x06, 0x06, 3);
  set(0x08, 0x08, 2); set(0x09, 0x09, 3);
  set(0x13, 0x13, 2); set(0x14, 0x14, 3); set(0x15, 0x15, 2);
  set(0x16, 0x16, 2); set(0x17, 0x17, 3); set(0x18, 0x18, 5); set(0x19, 0x19, 2);
  set(0x1a, 0x1a, 2); set(0x1b, 0x1b, 3); set(0x1c, 0x1c, 2);
  set(0x1f, 0x20, 2); set(0x22, 0x23, 2);
  set(0x24, 0x26, 3); set(0x29, 0x29, 2); set(0x2a, 0x2c, 3);
  set(0x2d, 0x3d, 2); set(0x44, 0x6d, 2); set(0x6e, 0x72, 3); set(0x74, 0x78, 3);
  set(0x90, 0xaf, 2); set(0xb0, 0xcf, 1); set(0xd0, 0xe2, 2);
  t[0xfa] = 4; t[0xfb] = 4; t[0xfc] = 3; t[0xfd] = 3; t[0xfe] = 2; t[0xff] = 2;
  return t;
})();

const WIDE_DEST_OPS = new Set([
  0x45, 0x53, 0x61,
  0x7d, 0x7e, 0x80, 0x81, 0x83, 0x84, 0x86, 0x89, 0x8b, 0x8c,
  0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5,
  0xab, 0xac, 0xad, 0xae, 0xaf,
  0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5,
  0xcb, 0xcc, 0xcd, 0xce, 0xcf
]);

const LIBRARY_PREFIXES = [
  'Landroidx/', 'Landroid/support/', 'Landroid/arch/', 'Lkotlin/', 'Lkotlinx/',
  'Lcom/google/android/gms/', 'Lcom/google/firebase/', 'Lcom/google/common/', 'Lcom/google/gson/',
  'Lcom/google/protobuf/', 'Lcom/google/android/material/', 'Lcom/google/ads/', 'Lcom/google/android/play/',
  'Lcom/google/android/exoplayer', 'Lcom/google/crypto/', 'Lcom/google/mlkit/', 'Lcom/google/zxing/',
  'Lcom/facebook/', 'Lcom/squareup/', 'Lokhttp3/', 'Lokio/', 'Lretrofit2/', 'Lcom/bumptech/',
  'Lio/reactivex/', 'Lorg/apache/', 'Lorg/jetbrains/', 'Lorg/bouncycastle/', 'Lorg/conscrypt/',
  'Lorg/chromium/', 'Lorg/json/', 'Lorg/slf4j/', 'Lorg/greenrobot/', 'Lorg/intellij/', 'Lorg/xmlpull/', 'Lorg/joda/',
  'Lcom/airbnb/', 'Lcom/appsflyer/', 'Lcom/adjust/', 'Lcom/braze/', 'Lcom/unity3d/', 'Lcom/huawei/',
  'Lcom/amazonaws/', 'Lcom/stripe/', 'Lio/sentry/', 'Lcom/crashlytics/', 'Lcom/mixpanel/',
  'Lcom/segment/', 'Lcom/onesignal/', 'Lio/flutter/', 'Lcom/reactnativecommunity/', 'Lcom/fasterxml/',
  'Ldagger/', 'Ljavax/', 'Ljava/', 'Lj$/', 'Lsun/', 'Ldalvik/', 'Lio/grpc/', 'Lio/netty/', 'Lcoil/',
  'Lcom/datadog/', 'Lcom/newrelic/', 'Lcom/dynatrace/', 'Lcom/group_ib/', 'Lcom/clevertap/',
  'Lcom/moengage/', 'Lcom/amplitude/', 'Lcom/branch/', 'Lcom/bugsnag/', 'Lcom/instabug/'
];

// Carefully bounded so words like "author", "authority", "spinner", "pinning" do NOT match.
const SENSITIVE_TEXT_RE = /pass(?:word|wd)|secret|credential|api[_ -]?key|access[_ -]?key|private[_ -]?key|auth[_ -]?(?:token|key|header)|\b(?:pwd|otp|cvv|token)\b/i;
const SENSITIVE_IDENT_RE = /pass(?:word|wd)|secret|cred(?:ential)?|api_?key|access_?key|private_?key|auth_?token|login_?data|^(?:pwd|pin|otp|cvv|token)$/i;

const CLEARTEXT_URL_RE = /^http:\/\/([a-z0-9.-]+\.[a-z]{2,})(?:\/|$|:)/i;
const IGNORED_HTTP_HOSTS = new Set([
  'schemas.android.com', 'schemas.openxmlformats.org', 'schemas.microsoft.com',
  'www.w3.org', 'xml.org', 'ns.adobe.com', 'purl.org', 'example.com', 'example.org',
  'localhost', '127.0.0.1', 'apache.org', 'www.apache.org', 'opensource.org',
  'creativecommons.org', 'xmlpull.org', 'java.sun.com', 'jcp.org', 'schema.org',
  'plus.google.com', 'www.google.com', 'www.google-analytics.com'
]);

function readUleb(buf, pos) {
  let result = 0; let shift = 0; let b;
  do {
    if (pos >= buf.length) return { value: result >>> 0, next: pos };
    b = buf[pos++];
    result |= (b & 0x7f) << shift;
    shift += 7;
  } while ((b & 0x80) && shift < 35);
  return { value: result >>> 0, next: pos };
}

function readLeUint(buf, pos, len) {
  let v = 0;
  for (let i = 0; i < len && pos + i < buf.length; i++) v += buf[pos + i] * (2 ** (8 * i));
  return v;
}

function parseStaticValues(buf, off, staticFieldIds, strFn, constFields) {
  if (!off || off >= buf.length || !staticFieldIds.length) return;
  let { value: n, next: p } = readUleb(buf, off);
  const limit = Math.min(n, staticFieldIds.length);
  for (let i = 0; i < limit && p < buf.length; i++) {
    const hdr = buf[p++];
    const vType = hdr & 0x1f;
    const vArg = (hdr >> 5) & 0x07;
    if (vType === 0x1e || vType === 0x1f) continue;
    if (vType === 0x1c || vType === 0x1d) break;
    const size = vType === 0x00 ? 1 : (vArg + 1);
    if (p + size > buf.length) break;
    if (vType === 0x17) {
      const s = strFn(readLeUint(buf, p, size));
      if (s) {
        const entry = { k: 'str', v: s };
        if (s === 'http://' || /^http:\/\/[:/?]?$/.test(s)) entry.httpPrefix = true;
        constFields.set(staticFieldIds[i], entry);
      }
    }
    p += size;
  }
}

function simpleClassName(desc) {
  const s = String(desc || '').replace(/^L/, '').replace(/;$/, '');
  const idx = s.lastIndexOf('/');
  return idx >= 0 ? s.slice(idx + 1) : s;
}

export function isLibraryClass(desc, appPackagePath) {
  if (appPackagePath && desc.startsWith(`L${appPackagePath}/`)) return false;
  for (const p of LIBRARY_PREFIXES) if (desc.startsWith(p)) return true;
  return false;
}

export function analyzeDexBytecode(buf, options = {}) {
  const appPackagePath = options.appPackage ? String(options.appPackage).replace(/\./g, '/') : '';
  const out = {
    ok: false,
    error: null,
    stats: { classes: 0, appClasses: 0, libraryClasses: 0, shortNamedClasses: 0, methodsAnalyzed: 0, instructions: 0, methodsSkipped: 0 },
    findings: [],
    appCleartextHosts: []
  };
  try {
    if (!Buffer.isBuffer(buf) || buf.length < 112 || buf.toString('ascii', 0, 4) !== 'dex\n') {
      out.error = 'NOT_DEX';
      return out;
    }
    const stringsN = buf.readUInt32LE(56), stringsOff = buf.readUInt32LE(60);
    const typesN = buf.readUInt32LE(64), typesOff = buf.readUInt32LE(68);
    const protosN = buf.readUInt32LE(72), protosOff = buf.readUInt32LE(76);
    const fieldsN = buf.readUInt32LE(80), fieldsOff = buf.readUInt32LE(84);
    const methodsN = buf.readUInt32LE(88), methodsOff = buf.readUInt32LE(92);
    const classesN = buf.readUInt32LE(96), classesOff = buf.readUInt32LE(100);

    if (classesN === 0 || classesN > 65536 || classesOff === 0 || classesOff + classesN * 32 > buf.length) {
      out.ok = true;
      return out;
    }

    const strCache = new Map();
    const str = (i) => {
      if (i >= stringsN) return '';
      let s = strCache.get(i);
      if (s !== undefined) return s;
      const offPos = stringsOff + i * 4;
      if (offPos + 4 > buf.length) return '';
      const dataOff = buf.readUInt32LE(offPos);
      if (dataOff >= buf.length) return '';
      const { next } = readUleb(buf, dataOff);
      let end = next;
      while (end < buf.length && buf[end] !== 0) end++;
      s = buf.toString('utf8', next, end);
      strCache.set(i, s);
      return s;
    };
    const typeDesc = (i) => {
      if (i >= typesN) return '';
      const offPos = typesOff + i * 4;
      if (offPos + 4 > buf.length) return '';
      return str(buf.readUInt32LE(offPos));
    };
    const fieldNameCache = new Map();
    const fieldName = (i) => {
      let n = fieldNameCache.get(i);
      if (n !== undefined) return n;
      if (i >= fieldsN) return '';
      const base = fieldsOff + i * 8;
      if (base + 8 > buf.length) return '';
      n = str(buf.readUInt32LE(base + 4));
      fieldNameCache.set(i, n);
      return n;
    };
    const protoCache = new Map();
    const protoInfo = (i) => {
      let info = protoCache.get(i);
      if (info) return info;
      if (i >= protosN) return { sig: '', paramTypes: [] };
      const base = protosOff + i * 12;
      if (base + 12 > buf.length) return { sig: '', paramTypes: [] };
      const ret = typeDesc(buf.readUInt32LE(base + 4));
      const paramsOff = buf.readUInt32LE(base + 8);
      const paramTypes = [];
      if (paramsOff && paramsOff + 4 <= buf.length) {
        const n = Math.min(buf.readUInt32LE(paramsOff), 256);
        for (let k = 0; k < n && paramsOff + 4 + (k + 1) * 2 <= buf.length; k++) {
          paramTypes.push(typeDesc(buf.readUInt16LE(paramsOff + 4 + k * 2)));
        }
      }
      info = { sig: `(${paramTypes.join('')})${ret}`, paramTypes };
      protoCache.set(i, info);
      return info;
    };
    const methodCache = new Map();
    const methodRef = (i) => {
      let m = methodCache.get(i);
      if (m) return m;
      if (i >= methodsN) return { cls: '', name: '', sig: '', paramTypes: [], key: '' };
      const base = methodsOff + i * 8;
      if (base + 8 > buf.length) return { cls: '', name: '', sig: '', paramTypes: [], key: '' };
      const cls = typeDesc(buf.readUInt16LE(base));
      const pinfo = protoInfo(buf.readUInt16LE(base + 2));
      const name = str(buf.readUInt32LE(base + 4));
      m = { idx: i, cls, name, sig: pinfo.sig, paramTypes: pinfo.paramTypes, key: `${cls}->${name}` };
      methodCache.set(i, m);
      return m;
    };
    const interfacesOf = (off) => {
      const list = [];
      if (!off || off + 4 > buf.length) return list;
      const n = Math.min(buf.readUInt32LE(off), 256);
      for (let k = 0; k < n && off + 4 + (k + 1) * 2 <= buf.length; k++) {
        list.push(typeDesc(buf.readUInt16LE(off + 4 + k * 2)));
      }
      return list;
    };

    const dexConstFields = new Map(); // fieldIdx -> { k: 'str' | 'constbytes' | 'constarr', ... }
    const keySinks = new Map();       // methodIdx -> Set<declaredParamIdx>
    const appCleartextHostSet = new Set();
    const add = (f) => out.findings.push(f);
    const parsedClasses = [];

    // -------- Pass 0: parse class headers, static_values, and prepare method lists --------
    for (let c = 0; c < classesN; c++) {
      const cb = classesOff + c * 32;
      const clsDesc = typeDesc(buf.readUInt32LE(cb));
      const interfaces = interfacesOf(buf.readUInt32LE(cb + 12));
      const classDataOff = buf.readUInt32LE(cb + 24);
      const staticValuesOff = buf.readUInt32LE(cb + 28);
      out.stats.classes++;
      if (/^L[a-z]{1,2}\//.test(clsDesc)) out.stats.shortNamedClasses++;
      const isLib = isLibraryClass(clsDesc, appPackagePath);
      if (isLib) out.stats.libraryClasses++;
      else out.stats.appClasses++;
      if (!classDataOff || classDataOff >= buf.length) continue;

      let p = classDataOff;
      let r;
      r = readUleb(buf, p); const staticN = r.value; p = r.next;
      r = readUleb(buf, p); const instN = r.value; p = r.next;
      r = readUleb(buf, p); const directN = r.value; p = r.next;
      r = readUleb(buf, p); const virtN = r.value; p = r.next;

      const staticFieldIds = [];
      let fieldIdx = 0;
      const maxEntries = Math.min(buf.length - p, 65536);
      const safeStaticN = Math.min(staticN, maxEntries);
      const safeInstN = Math.min(instN, maxEntries);
      const safeDirectN = Math.min(directN, maxEntries);
      const safeVirtN = Math.min(virtN, maxEntries);
      for (let k = 0; k < safeStaticN && p < buf.length; k++) {
        r = readUleb(buf, p); fieldIdx += r.value; p = r.next;
        r = readUleb(buf, p); p = r.next;
        staticFieldIds.push(fieldIdx);
      }
      for (let k = 0; k < safeInstN && p < buf.length; k++) {
        r = readUleb(buf, p); p = r.next;
        r = readUleb(buf, p); p = r.next;
      }

      parseStaticValues(buf, staticValuesOff, staticFieldIds, str, dexConstFields);

      const methods = [];
      let methodIdx = 0;
      for (let k = 0; k < safeDirectN + safeVirtN && p < buf.length; k++) {
        if (k === safeDirectN) methodIdx = 0;
        r = readUleb(buf, p); methodIdx += r.value; p = r.next;
        r = readUleb(buf, p); const accessFlags = r.value; p = r.next;
        r = readUleb(buf, p); const codeOff = r.value; p = r.next;
        if (!codeOff || codeOff + 16 > buf.length) continue;
        methods.push({ methodIdx, accessFlags, mref: methodRef(methodIdx), codeOff });
      }

      parsedClasses.push({
        clsDesc,
        origin: isLib ? 'library' : 'app',
        implTrust: interfaces.includes('Ljavax/net/ssl/X509TrustManager;'),
        implHost: interfaces.includes('Ljavax/net/ssl/HostnameVerifier;'),
        methods
      });
    }

    // -------- Pass 0b: harvest DEX-wide constant fields from <clinit>/<init> & 1-hop keySinks --------
    for (const cls of parsedClasses) {
      for (const m of cls.methods) {
        const insnsSize = buf.readUInt32LE(m.codeOff + 12);
        const insnsBase = m.codeOff + 16;
        if (insnsSize === 0 || insnsSize > MAX_INSNS_PER_METHOD || insnsBase + insnsSize * 2 > buf.length) continue;
        if (m.mref.name === '<clinit>' || m.mref.name === '<init>') {
          harvestInitFields(buf, m.codeOff, insnsBase, insnsSize, { str, methodRef, dexConstFields });
        }
        if (cls.origin === 'app') {
          harvestKeySinks(buf, m.codeOff, insnsBase, insnsSize, m, { methodRef, keySinks });
        }
      }
    }

    // -------- Pass 1: full method analysis with populated DEX-wide constFields & keySinks --------
    for (const cls of parsedClasses) {
      const { clsDesc, origin, implTrust, implHost, methods } = cls;
      for (const m of methods) {
        const { mref, codeOff } = m;
        const insnsSize = buf.readUInt32LE(codeOff + 12);
        const insnsBase = codeOff + 16;
        if (insnsSize === 0 || insnsSize > MAX_INSNS_PER_METHOD || insnsBase + insnsSize * 2 > buf.length) {
          out.stats.methodsSkipped++;
          continue;
        }

        // Structural rules
        if (implTrust && mref.name === 'checkServerTrusted' && insnsSize === 1 && buf.readUInt16LE(insnsBase) === 0x000e) {
          add({ rule: 'TLS_BYPASS_TRUSTMANAGER', severity: 'HIGH', origin, cls: clsDesc, method: mref.name, detail: 'X509TrustManager.checkServerTrusted has an empty body (accepts every certificate)' });
        }
        if (implHost && mref.name === 'verify' && insnsSize === 2) {
          const w0 = buf.readUInt16LE(insnsBase);
          const w1 = buf.readUInt16LE(insnsBase + 2);
          if ((w0 & 0xff) === 0x12 && ((w0 >> 12) & 0xf) === 1 && (w1 & 0xff) === 0x0f && ((w1 >> 8) & 0xff) === ((w0 >> 8) & 0xf)) {
            add({ rule: 'TLS_BYPASS_HOSTNAME', severity: 'HIGH', origin, cls: clsDesc, method: mref.name, detail: 'HostnameVerifier.verify unconditionally returns true' });
          }
        }
        if (mref.name === 'readObject' && mref.sig === '(Ljava/io/ObjectInputStream;)V') {
          add({ rule: 'DESERIALIZATION_HOOK', severity: 'MEDIUM', origin, cls: clsDesc, method: mref.name, detail: 'Custom readObject(ObjectInputStream) deserialization hook' });
        }

        out.stats.methodsAnalyzed++;
        scanMethod(buf, insnsBase, insnsSize, {
          clsDesc, origin, mref, methodRef, str, fieldName, typeDesc, add, out,
          dexConstFields, keySinks, appCleartextHostSet
        });
      }
    }

    out.appCleartextHosts = [...appCleartextHostSet];
    out.ok = true;
    return out;
  } catch (e) {
    out.error = `DEX_BYTECODE_PARSE_FAILED: ${e.message}`.slice(0, 160);
    return out;
  }
}

function decodeInstructionStarts(buf, base, size) {
  const u16 = (unit) => buf.readUInt16LE(base + unit * 2);
  const s16 = (unit) => buf.readInt16LE(base + unit * 2);
  const s32 = (unit) => buf.readInt32LE(base + unit * 2);
  const targets = new Set();
  const starts = [];
  for (let pc = 0; pc < size;) {
    const w = u16(pc);
    const op = w & 0xff;
    let len;
    if (op === 0x00 && w !== 0) {
      if (w === 0x0100 && pc + 1 < size) len = 4 + u16(pc + 1) * 2;
      else if (w === 0x0200 && pc + 1 < size) len = 2 + u16(pc + 1) * 4;
      else if (w === 0x0300 && pc + 3 < size) {
        const elemW = u16(pc + 1);
        const count = (u16(pc + 2) | (u16(pc + 3) << 16)) >>> 0;
        len = 4 + Math.floor((elemW * count + 1) / 2);
      } else len = 1;
      starts.push({ pc, op: -1, len });
      pc += Math.max(1, len);
      continue;
    }
    len = OP_LEN[op];
    if (pc + len > size) break;
    if (op === 0x28) targets.add(pc + ((w >> 8) << 24 >> 24));
    else if (op === 0x29) targets.add(pc + s16(pc + 1));
    else if (op === 0x2a) targets.add(pc + s32(pc + 1));
    else if (op >= 0x32 && op <= 0x3d) targets.add(pc + s16(pc + 1));
    else if (op === 0x2b || op === 0x2c) {
      const pay = pc + s32(pc + 1);
      if (pay >= 0 && pay + 3 < size) {
        const n = Math.min(u16(pay + 1), 4096);
        const tOff = op === 0x2b ? pay + 4 : pay + 2 + n * 2;
        for (let k = 0; k < n && tOff + k * 2 + 1 < size; k++) targets.add(pc + s32(tOff + k * 2));
        targets.add(pc + 3);
      }
    }
    starts.push({ pc, op, len });
    pc += len;
  }
  return { starts, targets };
}

function decodeInvokeRegs(buf, base, pc, op) {
  const w = buf.readUInt16LE(base + pc * 2);
  const A8 = (w >> 8) & 0xff;
  const A4 = (w >> 8) & 0xf;
  const range = op >= 0x74;
  const argc = range ? A8 : (w >> 12) & 0xf;
  const args = [];
  if (range) {
    const first = buf.readUInt16LE(base + (pc + 2) * 2);
    for (let k = 0; k < argc; k++) args.push(first + k);
  } else {
    const rw = buf.readUInt16LE(base + (pc + 2) * 2);
    const regsList = [rw & 0xf, (rw >> 4) & 0xf, (rw >> 8) & 0xf, (rw >> 12) & 0xf, A4];
    for (let k = 0; k < argc; k++) args.push(regsList[k]);
  }
  return args;
}

function harvestInitFields(buf, _codeOff, base, size, { str, methodRef, dexConstFields }) {
  const u16 = (unit) => buf.readUInt16LE(base + unit * 2);
  const { starts, targets } = decodeInstructionStarts(buf, base, size);
  let regs = new Map();
  let lastInvoke = null;
  for (const ins of starts) {
    if (targets.has(ins.pc)) { regs = new Map(); lastInvoke = null; }
    const { pc, op } = ins;
    if (op < 0) continue;
    const w = u16(pc);
    const A8 = (w >> 8) & 0xff, A4 = (w >> 8) & 0xf, B4 = (w >> 12) & 0xf;
    if ((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78)) {
      const m = methodRef(u16(pc + 1));
      const args = decodeInvokeRegs(buf, base, pc, op);
      const isStatic = op === 0x71 || op === 0x77;
      const recv = isStatic ? null : regs.get(args[0]);
      const arg0 = regs.get(args[isStatic ? 0 : 1]);
      if (m.key === 'Ljava/lang/String;->getBytes' && recv?.k === 'str') lastInvoke = { k: 'constbytes' };
      else if (m.key === 'Landroid/util/Base64;->decode' && (arg0?.k === 'str' || arg0?.k === 'constbytes')) lastInvoke = { k: 'constbytes' };
      else lastInvoke = null;
      continue;
    }
    if (op === 0x01 || op === 0x07) regs.set(A4, regs.get(B4));
    else if (op === 0x02 || op === 0x08) regs.set(A8, regs.get(u16(pc + 1)));
    else if (op === 0x0a || op === 0x0c) { if (lastInvoke) regs.set(A8, lastInvoke); else regs.delete(A8); lastInvoke = null; }
    else if (op === 0x1a || op === 0x1b) {
      const s = str(op === 0x1a ? u16(pc + 1) : buf.readUInt32LE(base + (pc + 1) * 2));
      const entry = { k: 'str', v: s };
      if (s === 'http://' || /^http:\/\/[:/?]?$/.test(s)) entry.httpPrefix = true;
      regs.set(A8, entry);
    } else if (op === 0x26) regs.set(A8, { k: 'constarr' });
    else if (op === 0x5b || op === 0x69) {
      const v = regs.get(op === 0x5b ? A4 : A8);
      if (v && (v.k === 'str' || v.k === 'constbytes' || v.k === 'constarr')) dexConstFields.set(u16(pc + 1), v);
    }
  }
}

function harvestKeySinks(buf, codeOff, base, size, m, { methodRef, keySinks }) {
  const registersSize = buf.readUInt16LE(codeOff);
  const insSize = buf.readUInt16LE(codeOff + 2);
  const isStatic = (m.accessFlags & 0x0008) !== 0;
  const p0 = registersSize - insSize;
  const paramRegs = new Map();
  let slot = p0 + (isStatic ? 0 : 1);
  for (let i = 0; i < m.mref.paramTypes.length; i++) {
    const pt = m.mref.paramTypes[i];
    if (pt === '[B' || pt === 'Ljava/lang/String;') paramRegs.set(slot, i);
    slot += (pt === 'J' || pt === 'D') ? 2 : 1;
  }
  if (paramRegs.size === 0) return;

  const u16 = (unit) => buf.readUInt16LE(base + unit * 2);
  const { starts } = decodeInstructionStarts(buf, base, size);
  const regs = new Map([...paramRegs.entries()].map(([r, idx]) => [r, idx]));
  let lastInvokeParam = null;
  for (const ins of starts) {
    const { pc, op } = ins;
    if (op < 0) continue;
    const w = u16(pc);
    const A8 = (w >> 8) & 0xff, A4 = (w >> 8) & 0xf, B4 = (w >> 12) & 0xf;
    if ((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78)) {
      const callee = methodRef(u16(pc + 1));
      const args = decodeInvokeRegs(buf, base, pc, op);
      const calleeStatic = op === 0x71 || op === 0x77;
      if (callee.key === 'Ljavax/crypto/spec/SecretKeySpec;-><init>') {
        const keyReg = args[1];
        if (regs.has(keyReg)) {
          if (!keySinks.has(m.methodIdx)) keySinks.set(m.methodIdx, new Set());
          keySinks.get(m.methodIdx).add(regs.get(keyReg));
        }
      } else if (callee.key === 'Ljava/lang/String;->getBytes' && !calleeStatic && regs.has(args[0])) {
        lastInvokeParam = regs.get(args[0]);
        continue;
      }
      lastInvokeParam = null;
    } else if (op === 0x07) {
      if (regs.has(B4)) regs.set(A4, regs.get(B4)); else regs.delete(A4);
    } else if (op === 0x08) {
      const src = u16(pc + 1);
      if (regs.has(src)) regs.set(A8, regs.get(src)); else regs.delete(A8);
    } else if (op === 0x0c) {
      if (lastInvokeParam !== null) regs.set(A8, lastInvokeParam); else regs.delete(A8);
      lastInvokeParam = null;
    }
  }
}

function scanMethod(buf, base, size, ctx) {
  const { clsDesc, origin, mref, methodRef, str, fieldName, typeDesc, add, out, dexConstFields, keySinks, appCleartextHostSet } = ctx;
  const u16 = (unit) => buf.readUInt16LE(base + unit * 2);
  const s16 = (unit) => buf.readInt16LE(base + unit * 2);
  const s32 = (unit) => buf.readInt32LE(base + unit * 2);

  const { starts, targets } = decodeInstructionStarts(buf, base, size);

  let regs = new Map();
  let lastInvoke = null;
  const setReg = (r, v) => { if (v) regs.set(r, v); else regs.delete(r); };
  const clear2 = (r) => { regs.delete(r); regs.delete(r + 1); };
  const found = (rule, detail, extra = {}) => add({ rule, origin, cls: clsDesc, method: mref.name, detail, ...extra });

  const recordConstStr = (reg, value) => {
    const entry = { k: 'str', v: value };
    if (origin === 'app' && value.startsWith('http://')) {
      if (value.length <= 200) {
        const um = CLEARTEXT_URL_RE.exec(value);
        if (um) {
          const host = um[1].toLowerCase();
          if (!IGNORED_HTTP_HOSTS.has(host) && !host.endsWith('.android.com') && !host.endsWith('.w3.org') && !host.endsWith('.apache.org')) {
            appCleartextHostSet.add(host);
          }
        } else if (value === 'http://' || /^http:\/\/[:/?]?$/.test(value)) {
          entry.httpPrefix = true;
        }
      }
    }
    setReg(reg, entry);
  };

  for (const ins of starts) {
    out.stats.instructions++;
    if (targets.has(ins.pc)) { regs = new Map(); lastInvoke = null; }
    const { pc, op } = ins;
    if (op < 0) continue;
    const w = u16(pc);
    const A8 = (w >> 8) & 0xff;
    const A4 = (w >> 8) & 0xf;
    const B4 = (w >> 12) & 0xf;

    if ((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78)) {
      const mIdx = u16(pc + 1);
      const m = methodRef(mIdx);
      const args = decodeInvokeRegs(buf, base, pc, op);
      const isStatic = op === 0x71 || op === 0x77;
      const arg = (i) => args[i + (isStatic ? 0 : 1)];
      const val = (i) => regs.get(arg(i));
      const recv = isStatic ? null : regs.get(args[0]);
      let result = null;

      // 1-hop same-DEX key helper check
      const sinkParams = keySinks.get(mIdx);
      if (sinkParams) {
        for (const pIdx of sinkParams) {
          const v = val(pIdx);
          if (v && (v.k === 'constbytes' || v.k === 'constarr' || v.k === 'str')) {
            found('HARDCODED_CRYPTO_KEY', `Constant key passed into SecretKeySpec helper ${m.name}()`, { severity: 'HIGH' });
            break;
          }
        }
      }

      switch (m.key) {
        case 'Landroid/webkit/WebSettings;->setAllowFileAccessFromFileURLs':
        case 'Landroid/webkit/WebSettings;->setAllowUniversalAccessFromFileURLs': {
          const v = val(0);
          if (v?.k === 'int' && v.v !== 0) found('WEBVIEW_FILE_ACCESS', `${m.name}(true)`, { severity: 'HIGH' });
          else if (!v || v.k !== 'int') found('WEBVIEW_FILE_ACCESS_DYNAMIC', `${m.name}(<non-constant>)`, { severity: 'INFO' });
          break;
        }
        case 'Landroid/webkit/WebSettings;->setAllowFileAccess': {
          const v = val(0);
          if (v?.k === 'int' && v.v !== 0) found('WEBVIEW_FILE_ACCESS', 'setAllowFileAccess(true)', { severity: 'LOW' });
          break;
        }
        case 'Landroid/webkit/WebView;->addJavascriptInterface':
          found('WEBVIEW_JS_BRIDGE', 'WebView.addJavascriptInterface', { severity: 'LOW' });
          break;
        case 'Landroid/webkit/SslErrorHandler;->proceed':
          if (mref.name === 'onReceivedSslError') found('TLS_BYPASS_SSL_ERROR', 'onReceivedSslError calls SslErrorHandler.proceed()', { severity: 'HIGH' });
          break;
        case 'Ljavax/crypto/spec/SecretKeySpec;-><init>': {
          const v = val(0);
          if (v && (v.k === 'constbytes' || v.k === 'constarr')) found('HARDCODED_CRYPTO_KEY', 'SecretKeySpec built from a compile-time constant', { severity: 'HIGH' });
          break;
        }
        case 'Ljavax/crypto/Cipher;->getInstance': {
          const v = val(0);
          if (v?.k === 'str' && (/\/ECB\//i.test(v.v) || /^(AES|DES|DESede)$/i.test(v.v))) found('ECB_CRYPTO', `Cipher.getInstance("${v.v}")`, { severity: 'MEDIUM' });
          break;
        }
        case 'Ldalvik/system/DexClassLoader;-><init>':
        case 'Ldalvik/system/PathClassLoader;-><init>':
        case 'Ldalvik/system/InMemoryDexClassLoader;-><init>':
          found('DYNAMIC_CODE_LOADING', m.cls, { severity: 'LOW' });
          break;
        case 'Ljava/lang/Runtime;->exec': {
          if (m.sig.startsWith('(Ljava/lang/String;)')) {
            const v = val(0);
            if (!v || v.k !== 'str') found('COMMAND_EXEC', 'Runtime.exec(String) with a non-constant command', { severity: 'MEDIUM' });
          }
          break;
        }
        case 'Landroid/database/sqlite/SQLiteDatabase;->rawQuery':
        case 'Landroid/database/sqlite/SQLiteDatabase;->execSQL': {
          if (mref.name !== 'onCreate' && mref.name !== 'onUpgrade' && mref.name !== 'onDowngrade' && mref.name !== 'onOpen') {
            const v = val(0);
            if (v?.k === 'dyn') found('SQL_INJECTION', `${m.name} with a concatenated SQL string`, { severity: 'MEDIUM' });
          }
          break;
        }
        case 'Ljava/io/ObjectInputStream;->readObject':
          found('DESERIALIZATION_CALL', 'ObjectInputStream.readObject()', { severity: 'MEDIUM' });
          break;
        case 'Landroid/util/Log;->d': case 'Landroid/util/Log;->i': case 'Landroid/util/Log;->v':
        case 'Landroid/util/Log;->w': case 'Landroid/util/Log;->e': {
          const tag = val(0); const msg = val(1);
          const tagHit = tag?.k === 'str' && SENSITIVE_TEXT_RE.test(tag.v);
          const msgHit = (msg?.k === 'str' && SENSITIVE_TEXT_RE.test(msg.v)) || Boolean(msg?.sensitive);
          if (tagHit || msgHit) {
            found('SENSITIVE_LOG', `Log.${m.name} with a sensitive-looking tag/message`, { severity: 'LOW' });
          }
          break;
        }
        case 'Ljava/lang/String;->getBytes':
          if (recv?.k === 'str') result = { k: 'constbytes' };
          break;
        case 'Landroid/util/Base64;->decode':
          if (val(0)?.k === 'str' || val(0)?.k === 'constbytes') result = { k: 'constbytes' };
          break;
        case 'Ljava/security/MessageDigest;->digest':
          if (val(0)?.k === 'constbytes' || val(0)?.k === 'constarr') result = { k: 'constbytes' };
          break;
        case 'Ljava/lang/StringBuilder;-><init>': {
          const initArg = val(0);
          const sb = {
            k: 'sb',
            sensitive: Boolean((initArg?.k === 'str' && SENSITIVE_TEXT_RE.test(initArg.v)) || initArg?.sensitive),
            hasHttpPrefix: Boolean(initArg?.httpPrefix),
            parts: initArg ? 1 : 0
          };
          if (!isStatic && args[0] !== undefined) regs.set(args[0], sb);
          break;
        }
        case 'Ljava/lang/StringBuilder;->append': {
          const sb = recv?.k === 'sb' ? recv : { k: 'sb', sensitive: false, hasHttpPrefix: false, parts: 0 };
          const a = val(0);
          if ((a?.k === 'str' && SENSITIVE_TEXT_RE.test(a.v)) || a?.sensitive) sb.sensitive = true;
          if (a?.httpPrefix && sb.parts === 0) sb.hasHttpPrefix = true;
          sb.parts++;
          if (!isStatic && args[0] !== undefined) regs.set(args[0], sb);
          result = sb;
          break;
        }
        case 'Ljava/lang/StringBuilder;->toString': {
          const sb = recv?.k === 'sb' ? recv : null;
          if (origin === 'app' && sb?.hasHttpPrefix && sb.parts >= 2) {
            appCleartextHostSet.add('<dynamic-http-url>');
          }
          result = { k: 'dyn', sensitive: Boolean(sb?.sensitive) };
          break;
        }
        case 'Ljava/lang/String;->format':
        case 'Ljava/lang/String;->concat': {
          const a0 = val(0);
          const isSens = (recv?.k === 'str' && SENSITIVE_TEXT_RE.test(recv.v)) || (a0?.k === 'str' && SENSITIVE_TEXT_RE.test(a0.v)) || Boolean(recv?.sensitive || a0?.sensitive);
          if (origin === 'app' && m.name === 'concat' && recv?.httpPrefix) appCleartextHostSet.add('<dynamic-http-url>');
          result = { k: 'dyn', sensitive: isSens };
          break;
        }
        default:
      }
      lastInvoke = result;
      continue;
    }

    switch (op) {
      case 0x01: case 0x07: setReg(A4, regs.get(B4)); break;
      case 0x02: case 0x08: setReg(A8, regs.get(u16(pc + 1))); break;
      case 0x03: case 0x09: setReg(u16(pc + 1), regs.get(u16(pc + 2))); break;
      case 0x04: case 0x05: case 0x06: clear2(op === 0x04 ? A4 : op === 0x05 ? A8 : u16(pc + 1)); break;
      case 0x0a: case 0x0c: setReg(A8, lastInvoke); lastInvoke = null; break;
      case 0x0b: clear2(A8); lastInvoke = null; break;
      case 0x0d: regs.delete(A8); break;
      case 0x12: setReg(A4, { k: 'int', v: (B4 << 28) >> 28 }); break;
      case 0x13: setReg(A8, { k: 'int', v: s16(pc + 1) }); break;
      case 0x14: setReg(A8, { k: 'int', v: s32(pc + 1) }); break;
      case 0x15: setReg(A8, { k: 'int', v: u16(pc + 1) << 16 }); break;
      case 0x16: case 0x17: case 0x18: case 0x19: clear2(A8); break;
      case 0x1a: recordConstStr(A8, str(u16(pc + 1))); break;
      case 0x1b: recordConstStr(A8, str(buf.readUInt32LE(base + (pc + 1) * 2))); break;
      case 0x22: { // new-instance vAA, type@BBBB
        const simple = simpleClassName(typeDesc(u16(pc + 1)));
        if (SENSITIVE_IDENT_RE.test(simple)) setReg(A8, { k: 'obj', sensitive: true });
        else regs.delete(A8);
        break;
      }
      case 0x26: setReg(A8, { k: 'constarr' }); break;
      case 0x54: { // iget-object vA, vB, field@CCCC
        const fIdx = u16(pc + 1);
        const fVal = dexConstFields.get(fIdx);
        if (fVal) setReg(A4, fVal);
        else if (SENSITIVE_IDENT_RE.test(fieldName(fIdx))) setReg(A4, { k: 'dyn', sensitive: true });
        else regs.delete(A4);
        break;
      }
      case 0x62: { // sget-object vAA, field@BBBB
        const fIdx = u16(pc + 1);
        const fVal = dexConstFields.get(fIdx);
        if (fVal) setReg(A8, fVal);
        else if (SENSITIVE_IDENT_RE.test(fieldName(fIdx))) setReg(A8, { k: 'dyn', sensitive: true });
        else regs.delete(A8);
        break;
      }
      case 0x1f: case 0x1d: case 0x1e: case 0x27: break;
      default:
        if ((op >= 0x1c && op <= 0x23) || (op >= 0x2d && op <= 0x31) || (op >= 0x44 && op <= 0x4a) ||
            (op >= 0x52 && op <= 0x58) || (op >= 0x60 && op <= 0x66) || (op >= 0x7b && op <= 0xe2) ||
            op === 0xfe || op === 0xff) {
          const A4Dest = op === 0x20 || op === 0x21 || op === 0x23 || (op >= 0x52 && op <= 0x58) ||
            (op >= 0x7b && op <= 0x8f) || (op >= 0xb0 && op <= 0xd7);
          const dest = A4Dest ? A4 : A8;
          if (WIDE_DEST_OPS.has(op)) clear2(dest);
          else regs.delete(dest);
        }
    }
  }
}
