/**
 * BinaryAxmlDecoder — Pure Node.js Android Binary XML (AXML) decoder.
 *
 * Decodes compiled Android res/xml/*.xml and AndroidManifest.xml chunks
 * (RES_XML_TYPE 0x0003, RES_STRING_POOL_TYPE 0x0001 UTF-8 & UTF-16LE,
 * START_ELEMENT 0x0102, END_ELEMENT 0x0103) with zero external dependencies,
 * and audits decoded `network_security_config.xml` for real OWASP MASVS risks.
 */

const RES_STRING_POOL_TYPE = 0x0001;
const RES_XML_TYPE = 0x0003;
const RES_XML_START_ELEMENT_TYPE = 0x0102;
const RES_XML_END_ELEMENT_TYPE = 0x0103;
const RES_XML_CDATA_TYPE = 0x0104;
const RES_XML_RESOURCE_MAP_TYPE = 0x0180;

// Authoritative android: framework attribute resource IDs (android.R.attr). Release builds may strip or
// obfuscate attribute names in the string pool; the resource map chunk is then the only reliable identity.
const ANDROID_ATTR_NAMES = {
  0x01010003: 'name',
  0x01010006: 'permission',
  0x01010007: 'readPermission',
  0x01010008: 'writePermission',
  0x0101000e: 'enabled',
  0x0101000f: 'debuggable',
  0x01010010: 'exported',
  0x01010018: 'authorities',
  0x0101001b: 'grantUriPermissions',
  0x0101020c: 'minSdkVersion',
  0x0101021b: 'versionCode',
  0x0101021c: 'versionName',
  0x01010270: 'targetSdkVersion',
  0x01010280: 'allowBackup',
  0x010104ec: 'usesCleartextTraffic'
};
const UTF8_FLAG = 0x00000100;

const TYPE_STRING = 0x03;
const TYPE_INT_DEC = 0x10;
const TYPE_INT_HEX = 0x11;
const TYPE_INT_BOOLEAN = 0x12;

function readStringPool(buf, chunkStart, chunkSize) {
  const stringCount = buf.readUInt32LE(chunkStart + 8);
  const flags = buf.readUInt32LE(chunkStart + 16);
  const stringsStart = buf.readUInt32LE(chunkStart + 20);
  const isUtf8 = (flags & UTF8_FLAG) !== 0;

  const offsetsStart = chunkStart + 28;
  const dataBase = chunkStart + stringsStart;
  const strings = [];

  for (let i = 0; i < stringCount; i++) {
    const offPos = offsetsStart + i * 4;
    if (offPos + 4 > chunkStart + chunkSize) break;
    const relOff = buf.readUInt32LE(offPos);
    let p = dataBase + relOff;
    if (p >= chunkStart + chunkSize) {
      strings.push('');
      continue;
    }

    if (isUtf8) {
      // Skip UTF-16 length (1 or 2 bytes)
      const c1 = buf[p++];
      if ((c1 & 0x80) !== 0) p++;
      // Read UTF-8 byte length (1 or 2 bytes)
      let byteLen = buf[p++];
      if ((byteLen & 0x80) !== 0) {
        byteLen = ((byteLen & 0x7f) << 8) | buf[p++];
      }
      const end = Math.min(chunkStart + chunkSize, p + byteLen);
      strings.push(buf.subarray(p, end).toString('utf8'));
    } else {
      let charLen = buf.readUInt16LE(p);
      p += 2;
      if ((charLen & 0x8000) !== 0) {
        charLen = ((charLen & 0x7fff) << 16) | buf.readUInt16LE(p);
        p += 2;
      }
      const byteLen = charLen * 2;
      const end = Math.min(chunkStart + chunkSize, p + byteLen);
      strings.push(buf.subarray(p, end).toString('utf16le'));
    }
  }
  return strings;
}

/**
 * Reads the global string pool of a compiled resources.arsc (RES_TABLE_TYPE 0x0002).
 * Used to scan compiled values/strings.xml for hardcoded secrets. Returns [] on malformed input.
 */
export function readArscGlobalStrings(buf) {
  try {
    if (!Buffer.isBuffer(buf) || buf.length < 24 || buf.readUInt16LE(0) !== 0x0002) return [];
    const tableHeader = buf.readUInt16LE(2);
    const poolStart = tableHeader;
    if (buf.readUInt16LE(poolStart) !== RES_STRING_POOL_TYPE) return [];
    const poolSize = buf.readUInt32LE(poolStart + 4);
    if (poolSize < 28 || poolStart + poolSize > buf.length) return [];
    return readStringPool(buf, poolStart, poolSize);
  } catch {
    return [];
  }
}

function xmlEsc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function isBinaryAxml(buf) {
  return Buffer.isBuffer(buf) && buf.length >= 8 && buf.readUInt16LE(0) === RES_XML_TYPE;
}

/**
 * Decodes an Android Binary AXML buffer into a structured element list + XML string.
 * If the buffer is already plain UTF-8 XML text, returns it directly.
 */
export function decodeBinaryAxml(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 8) {
    return { ok: false, error: 'INVALID_BUFFER', xml: '', elements: [] };
  }
  if (!isBinaryAxml(buf)) {
    const text = buf.toString('utf8').trim();
    if (text.startsWith('<')) {
      return { ok: true, format: 'plain-xml', xml: text, elements: [] };
    }
    return { ok: false, error: 'NOT_AXML_OR_XML', xml: '', elements: [] };
  }

  let pos = buf.readUInt16LE(2); // root header size (usually 8)
  let strings = [];
  let resourceMap = [];
  const elements = [];
  const xmlLines = [];
  let depth = 0;

  while (pos + 8 <= buf.length) {
    const type = buf.readUInt16LE(pos);
    const headerSize = buf.readUInt16LE(pos + 2);
    const chunkSize = buf.readUInt32LE(pos + 4);
    if (chunkSize < 8 || pos + chunkSize > buf.length) break;

    if (type === RES_STRING_POOL_TYPE) {
      strings = readStringPool(buf, pos, chunkSize);
    } else if (type === RES_XML_RESOURCE_MAP_TYPE) {
      resourceMap = [];
      for (let o = pos + headerSize; o + 4 <= pos + chunkSize; o += 4) resourceMap.push(buf.readUInt32LE(o));
    } else if (type === RES_XML_START_ELEMENT_TYPE && pos + 36 <= buf.length) {
      const nameIdx = buf.readUInt32LE(pos + 20);
      const attrStart = buf.readUInt16LE(pos + 24);
      const attrSize = buf.readUInt16LE(pos + 26);
      const attrCount = buf.readUInt16LE(pos + 28);
      const tagName = strings[nameIdx] || `tag_${nameIdx}`;

      const attrs = {};
      const attrPairs = [];
      let aPos = pos + headerSize + attrStart;
      // Standard Android AXML puts attributes right at pos + 36 (headerSize=16 + 20 ext)
      if (headerSize === 16 && attrStart === 20) aPos = pos + 36;

      for (let i = 0; i < attrCount && aPos + attrSize <= pos + chunkSize; i++) {
        const aNameIdx = buf.readUInt32LE(aPos + 4);
        const rawValIdx = buf.readInt32LE(aPos + 8);
        const valType = buf[aPos + 15];
        const valData = buf.readInt32LE(aPos + 16);
        const mappedName = ANDROID_ATTR_NAMES[resourceMap[aNameIdx]];
        const attrName = mappedName || strings[aNameIdx] || `attr_${aNameIdx}`;

        let value;
        if (valType === TYPE_STRING && rawValIdx >= 0 && rawValIdx < strings.length) {
          value = strings[rawValIdx];
        } else if (valType === TYPE_INT_BOOLEAN) {
          value = valData !== 0 ? 'true' : 'false';
        } else if (valType === TYPE_INT_DEC) {
          value = String(valData);
        } else if (valType === TYPE_INT_HEX) {
          value = `0x${(valData >>> 0).toString(16)}`;
        } else if (rawValIdx >= 0 && rawValIdx < strings.length) {
          value = strings[rawValIdx];
        } else {
          value = String(valData);
        }

        attrs[attrName] = value;
        attrPairs.push(`${attrName}="${xmlEsc(value)}"`);
        aPos += attrSize;
      }

      const elObj = { tag: tagName, depth, attrs, text: '' };
      elements.push(elObj);
      const indent = '  '.repeat(depth);
      xmlLines.push(`${indent}<${tagName}${attrPairs.length ? ' ' + attrPairs.join(' ') : ''}>`);
      depth++;
    } else if (type === RES_XML_CDATA_TYPE && pos + 24 <= buf.length) {
      const dataIdx = buf.readUInt32LE(pos + 16);
      const textVal = (dataIdx < strings.length ? strings[dataIdx] : '').trim();
      if (textVal) {
        // Attach to most recently opened element
        for (let idx = elements.length - 1; idx >= 0; idx--) {
          if (elements[idx].depth === depth - 1) {
            elements[idx].text = elements[idx].text ? `${elements[idx].text} ${textVal}` : textVal;
            break;
          }
        }
        xmlLines.push(`${'  '.repeat(depth)}${xmlEsc(textVal)}`);
      }
    } else if (type === RES_XML_END_ELEMENT_TYPE && pos + 24 <= buf.length) {
      depth = Math.max(0, depth - 1);
      const nameIdx = buf.readUInt32LE(pos + 20);
      const tagName = strings[nameIdx] || `tag_${nameIdx}`;
      xmlLines.push(`${'  '.repeat(depth)}</${tagName}>`);
    }

    pos += chunkSize;
  }

  return {
    ok: true,
    format: 'binary-axml',
    stringCount: strings.length,
    elements,
    xml: xmlLines.join('\n')
  };
}

/**
 * Audits decoded network_security_config.xml content (either from Binary AXML or plain XML).
 */
export function auditNetworkSecurityConfig(decoded) {
  const xml = typeof decoded === 'string' ? decoded : String(decoded?.xml || '');
  const elements = Array.isArray(decoded?.elements) ? decoded.elements : [];

  let baseCleartextPermitted = false;
  let domainCleartextCount = 0;
  const cleartextDomains = [];
  const allConfiguredDomains = [];
  const pinnedHashes = [];
  let trustsUserCertsInProd = false;
  let trustsUserCertsInDebug = false;
  let hasCertificatePinning = false;
  let inBaseConfig = false;
  let inDebugOverrides = false;
  let inCleartextDomainConfig = false;

  if (elements.length > 0) {
    let baseDepth = -1;
    let debugDepth = -1;
    let domainCfgDepth = -1;
    for (const el of elements) {
      if (baseDepth !== -1 && el.depth <= baseDepth) { inBaseConfig = false; baseDepth = -1; }
      if (debugDepth !== -1 && el.depth <= debugDepth) { inDebugOverrides = false; debugDepth = -1; }
      if (domainCfgDepth !== -1 && el.depth <= domainCfgDepth) { inCleartextDomainConfig = false; domainCfgDepth = -1; }

      if (el.tag === 'base-config') {
        inBaseConfig = true;
        baseDepth = el.depth;
        if (el.attrs?.cleartextTrafficPermitted === 'true') baseCleartextPermitted = true;
      } else if (el.tag === 'debug-overrides') {
        inDebugOverrides = true;
        debugDepth = el.depth;
      } else if (el.tag === 'domain-config') {
        if (el.attrs?.cleartextTrafficPermitted === 'true') {
          domainCleartextCount++;
          inCleartextDomainConfig = true;
          domainCfgDepth = el.depth;
        }
      } else if (el.tag === 'domain' && el.text) {
        allConfiguredDomains.push(el.text);
        if (inCleartextDomainConfig) cleartextDomains.push(el.text);
      } else if (el.tag === 'certificates') {
        if (el.attrs?.src === 'user') {
          if (inDebugOverrides) trustsUserCertsInDebug = true;
          else trustsUserCertsInProd = true;
        }
      } else if (el.tag === 'pin-set' || el.tag === 'pin') {
        hasCertificatePinning = true;
        if (el.tag === 'pin' && el.text) pinnedHashes.push(el.text);
      }
    }
  } else if (xml) {
    baseCleartextPermitted = /<base-config[^>]*cleartextTrafficPermitted\s*=\s*"true"/i.test(xml);
    domainCleartextCount = (xml.match(/<domain-config[^>]*cleartextTrafficPermitted\s*=\s*"true"/gi) || []).length;
    hasCertificatePinning = /<pin-set\b/i.test(xml);
    const debugBlock = (xml.match(/<debug-overrides[\s\S]*?<\/debug-overrides>/i) || [''])[0];
    const withoutDebug = xml.replace(/<debug-overrides[\s\S]*?<\/debug-overrides>/gi, '');
    trustsUserCertsInDebug = /src\s*=\s*"user"/i.test(debugBlock);
    trustsUserCertsInProd = /src\s*=\s*"user"/i.test(withoutDebug);
    const domBlockRe = /<domain-config[^>]*cleartextTrafficPermitted\s*=\s*"true"[^>]*>([\s\S]*?)<\/domain-config>/gi;
    let m;
    while ((m = domBlockRe.exec(xml)) !== null) {
      const dmRe = /<domain[^>]*>([^<]+)<\/domain>/gi;
      let dm;
      while ((dm = dmRe.exec(m[1])) !== null) cleartextDomains.push(dm[1].trim());
    }
  }

  const findings = [];
  if (baseCleartextPermitted) {
    findings.push({
      id: 'NSC-BASE-CLEARTEXT-TRUE',
      severity: 'HIGH',
      title: 'ملف network_security_config يسمح بالاتصال غير المشفر عالمياً (base-config cleartextTrafficPermitted=true)',
      impact: 'يفتح جميع نطاقات التطبيق لاتصالات HTTP غير مشفرة ويلغي حماية HTTPS الافتراضية في أندرويد.',
      recommendation: 'اضبط <base-config cleartextTrafficPermitted="false"> وقيّد أي استثناء ضروري بنطاق محدد فقط.'
    });
  } else if (domainCleartextCount > 0) {
    const domListText = cleartextDomains.length ? `: ${cleartextDomains.join('، ')}` : '';
    findings.push({
      id: 'NSC-DOMAIN-CLEARTEXT',
      severity: cleartextDomains.every((d) => /^(localhost|127\.0\.0\.1|10\.0\.2\.2)$/i.test(d)) && cleartextDomains.length > 0 ? 'LOW' : 'MEDIUM',
      title: `ملف network_security_config يستثني ${domainCleartextCount} domain-config للاتصال غير المشفر (HTTP)${domListText}`,
      impact: 'تسمح الاستثناءات بمرور بيانات غير مشفرة للنطاقات المحددة داخل التطبيق.',
      recommendation: 'راجع النطاقات المستثناة وحدّثها إلى HTTPS لإزالة استثناءات cleartext.'
    });
  }
  if (trustsUserCertsInProd) {
    findings.push({
      id: 'NSC-USER-CA-TRUSTED-IN-PROD',
      severity: 'HIGH',
      title: 'ملف network_security_config يثق بشهادات المستخدم (<certificates src="user"/>) في الإنتاج!',
      impact: 'يسمح لبرمجيات أو شبكات مخترقة بتثبيت شهادة جذر محلية وفك تشفير حركة HTTPS للتطبيق.',
      recommendation: 'انقل <certificates src="user"/> إلى <debug-overrides> فقط ولا تثق بشهادات المستخدم في الإنتاج.'
    });
  }

  return {
    baseCleartextPermitted,
    domainCleartextCount,
    cleartextDomains,
    allConfiguredDomains,
    trustsUserCertsInProd,
    trustsUserCertsInDebug,
    hasCertificatePinning,
    pinnedHashCount: pinnedHashes.length,
    decodedXmlPreview: xml.slice(0, 1500),
    findings
  };
}
