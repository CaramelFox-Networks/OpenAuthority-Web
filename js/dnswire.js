/*
 * OpenAuthority: a small DNS wire-format (RFC 1035) decoder for displaying evidence
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

// For display only: it decodes what a resolver answered so people can read it.
// It does not validate DNSSEC; the API does that at check time and the
// independent monitor does it again from the same bytes.

export const RR_TYPES = {
  1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 41: 'OPT',
  43: 'DS', 46: 'RRSIG', 47: 'NSEC', 48: 'DNSKEY', 50: 'NSEC3', 51: 'NSEC3PARAM', 257: 'CAA'
};
export const DNSSEC_ALGORITHMS = {
  5: 'RSASHA1', 7: 'RSASHA1-NSEC3-SHA1', 8: 'RSASHA256', 10: 'RSASHA512', 13: 'ECDSAP256SHA256',
  14: 'ECDSAP384SHA384', 15: 'ED25519', 16: 'ED448'
};
const DIGEST_TYPES = { 1: 'SHA-1', 2: 'SHA-256', 4: 'SHA-384' };
const RCODES = { 0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED' };

export function base64ToBytes(b64) {
  let s = String(b64 || '').replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const hex = bytes => [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');

class Reader {
  constructor(bytes) { this.b = bytes; this.p = 0; }
  need(n) { if (this.p + n > this.b.length) throw new Error('truncated DNS message'); }
  u8() { this.need(1); return this.b[this.p++]; }
  u16() { this.need(2); const v = (this.b[this.p] << 8) | this.b[this.p + 1]; this.p += 2; return v; }
  u32() { this.need(4); const v = ((this.b[this.p] << 24) >>> 0) + (this.b[this.p + 1] << 16) + (this.b[this.p + 2] << 8) + this.b[this.p + 3]; this.p += 4; return v; }
  bytes(n) { this.need(n); const v = this.b.subarray(this.p, this.p + n); this.p += n; return v; }

  // A domain name, following compression pointers (RFC 1035 §4.1.4)
  name() {
    const labels = [];
    let pos = this.p, jumped = false, hops = 0;
    for (;;) {
      if (pos >= this.b.length) throw new Error('truncated name');
      const len = this.b[pos];
      if (len === 0) { pos++; break; }
      if ((len & 0xc0) === 0xc0) {
        if (pos + 1 >= this.b.length || ++hops > 64) throw new Error('bad name pointer');
        const ptr = ((len & 0x3f) << 8) | this.b[pos + 1];
        if (!jumped) this.p = pos + 2;
        jumped = true;
        pos = ptr;
        continue;
      }
      if ((len & 0xc0) !== 0) throw new Error('unsupported label type');
      if (pos + 1 + len > this.b.length) throw new Error('truncated label');
      labels.push(String.fromCharCode(...this.b.subarray(pos + 1, pos + 1 + len)));
      pos += 1 + len;
    }
    if (!jumped) this.p = pos;
    return labels.length ? labels.join('.') + '.' : '.';
  }
}

// RFC 4034 Appendix B
function keyTag(rdata) {
  let ac = 0;
  for (let i = 0; i < rdata.length; i++) ac += i & 1 ? rdata[i] : rdata[i] << 8;
  ac += (ac >> 16) & 0xffff;
  return ac & 0xffff;
}

function typeBitmap(bytes) {
  const types = [];
  for (let i = 0; i + 2 <= bytes.length;) {
    const window = bytes[i], len = bytes[i + 1];
    for (let j = 0; j < len && i + 2 + j < bytes.length; j++) {
      for (let bit = 0; bit < 8; bit++) {
        if (bytes[i + 2 + j] & (0x80 >> bit)) {
          const t = window * 256 + j * 8 + bit;
          types.push(RR_TYPES[t] || `TYPE${t}`);
        }
      }
    }
    i += 2 + len;
  }
  return types;
}

function rdataOf(type, r, rdlength) {
  const end = r.p + rdlength;
  const start = r.p;
  try {
    switch (type) {
      case 1: return { text: [...r.bytes(4)].join('.') };
      case 28: {
        const b = r.bytes(16), parts = [];
        for (let i = 0; i < 16; i += 2) parts.push(((b[i] << 8) | b[i + 1]).toString(16));
        return { text: parts.join(':').replace(/(^|:)0(:0)+(:|$)/, '::') };
      }
      case 2: case 5: case 12: return { text: r.name() };
      case 15: { const pref = r.u16(); return { text: `${pref} ${r.name()}` }; }
      case 6: {
        const mname = r.name(), rname = r.name();
        const serial = r.u32(); r.u32(); r.u32(); r.u32(); const minimum = r.u32();
        return { text: `${mname} ${rname} serial ${serial} minimum ${minimum}` };
      }
      case 16: {
        const strings = [];
        while (r.p < end) { const len = r.u8(); strings.push(new TextDecoder().decode(r.bytes(len))); }
        return { strings, text: strings.join('') };
      }
      case 43: {
        const tag = r.u16(), alg = r.u8(), digestType = r.u8(), digest = hex(r.bytes(end - r.p));
        return { keyTag: tag, algorithm: alg, digestType,
          text: `key tag ${tag}, ${DNSSEC_ALGORITHMS[alg] || `algorithm ${alg}`}, ${DIGEST_TYPES[digestType] || `digest ${digestType}`} ${digest}` };
      }
      case 46: {
        const covered = r.u16(), alg = r.u8(), labels = r.u8(), ttl = r.u32();
        const expiration = r.u32(), inception = r.u32(), tag = r.u16(), signer = r.name();
        r.bytes(end - r.p);
        const iso = t => new Date(t * 1000).toISOString().replace('.000Z', 'Z');
        return { covered: RR_TYPES[covered] || `TYPE${covered}`, algorithm: alg, keyTag: tag, signer,
          text: `signs ${RR_TYPES[covered] || covered} with ${DNSSEC_ALGORITHMS[alg] || `algorithm ${alg}`}, key tag ${tag}, by ${signer}, valid ${iso(inception)} to ${iso(expiration)}`,
          labels, ttl };
      }
      case 48: {
        const rdata = r.b.subarray(start, end);
        const flags = r.u16(); r.u8(); const alg = r.u8(); r.bytes(end - r.p);
        const role = flags & 0x0001 ? 'KSK' : flags & 0x0100 ? 'ZSK' : 'key';
        const tag = keyTag(rdata);
        return { flags, algorithm: alg, keyTag: tag, role,
          text: `${role} (flags ${flags}), ${DNSSEC_ALGORITHMS[alg] || `algorithm ${alg}`}, key tag ${tag}` };
      }
      case 47: {
        const next = r.name();
        return { text: `next ${next}; types ${typeBitmap(r.bytes(end - r.p)).join(' ')}` };
      }
      case 50: {
        const hashAlg = r.u8(), flags = r.u8(), iterations = r.u16();
        const salt = r.bytes(r.u8()); const hashLen = r.u8(); r.bytes(hashLen);
        return { text: `hash ${hashAlg}, flags ${flags}, ${iterations} iterations, salt ${salt.length ? hex(salt) : '-'}; types ${typeBitmap(r.bytes(end - r.p)).join(' ')}` };
      }
      default:
        return { text: `${rdlength} bytes: ${hex(r.bytes(rdlength)).slice(0, 64)}${rdlength > 32 ? '…' : ''}` };
    }
  } finally {
    r.p = end;
  }
}

function record(r) {
  const name = r.name();
  const type = r.u16(), klass = r.u16(), ttl = r.u32(), rdlength = r.u16();
  if (type === 41) {   // EDNS OPT pseudo-record: class is the UDP size, TTL carries the DO bit
    r.bytes(rdlength);
    return { name, type: 'OPT', ttl: 0, edns: { udpSize: klass, dnssecOk: !!(ttl & 0x8000) }, text: `EDNS, ${klass}-byte UDP${ttl & 0x8000 ? ', DNSSEC OK' : ''}` };
  }
  return { name, type: RR_TYPES[type] || `TYPE${type}`, ttl, ...rdataOf(type, r, rdlength) };
}

/** Decode a DNS message (Uint8Array or base64) into its header and sections. */
export function decodeDnsMessage(input) {
  const bytes = typeof input === 'string' ? base64ToBytes(input) : input;
  const r = new Reader(bytes);
  r.u16();   // id
  const flags = r.u16();
  const counts = [r.u16(), r.u16(), r.u16(), r.u16()];
  const questions = [];
  for (let i = 0; i < counts[0]; i++) {
    const name = r.name(); const type = r.u16(); r.u16();
    questions.push({ name, type: RR_TYPES[type] || `TYPE${type}` });
  }
  const section = n => Array.from({ length: n }, () => record(r));
  const answers = section(counts[1]), authority = section(counts[2]), additional = section(counts[3]);
  return {
    rcode: RCODES[flags & 0x000f] || `RCODE${flags & 0x000f}`,
    flags: { qr: !!(flags & 0x8000), aa: !!(flags & 0x0400), tc: !!(flags & 0x0200), rd: !!(flags & 0x0100),
      ra: !!(flags & 0x0080), ad: !!(flags & 0x0020), cd: !!(flags & 0x0010) },
    questions, answers, authority, additional
  };
}
