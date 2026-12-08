// Mock API data in the shapes the OpenAuthority API returns (src/routes/*.ts).
// Covers every badge case, and includes hostile strings to prove escaping.

export const XSS = '<img src=x onerror="window.__xss=1">';
const now = Date.now();
const H = 3600e3, D = 24 * H;
const iso = ms => new Date(ms).toISOString();
export const EVIDENCE = (n) => String(n).repeat(64).slice(0, 64);

const ca = (id, cn, o = {}) => ({
  id,
  subject: `C=US, O=Example, CN=${cn}`,
  issuer: `C=US, O=Example, CN=${cn}`,
  serial_number: `0${id}ab`,
  status: 'active',
  created_at: iso(now - 200 * D),
  verified_at: iso(now - 200 * D),
  not_before: '2026-01-01T00:00:00.000Z',
  not_after: iso(now + 3000 * D),
  last_check_at: iso(now - 2 * H),
  last_success_at: iso(now - 2 * H),
  name_constraints_dns: [`${cn.split(' ')[0].toLowerCase()}.example`],
  name_constraints_ip: [],
  name_constraints_email: [],
  fingerprint_sha256: String(id).repeat(64).slice(0, 64),
  fingerprint_sha512: String(id).repeat(128).slice(0, 128),
  successful_verification_count: 100,
  consecutive_failures: 0,
  ip_scope: 'excluded',
  key: { type: 'RSA', bits: 4096, signature_algorithm: 'sha512WithRSAEncryption' },
  ...o
});

export const CAS = [
  ca(1, 'Healthy Root', { ip_scope: 'permitted', name_constraints_ip: ['192.0.2.0/24'], name_constraints_email: ['healthy.example'] }),
  ca(2, 'Open Root', { ip_scope: 'unconstrained', key: { type: 'EC', curve: 'P-384', signature_algorithm: 'ecdsa-with-SHA384' } }),
  ca(3, 'Failing Root', { consecutive_failures: 2, last_success_at: iso(now - 3 * D) }),
  ca(4, 'Weak Root', { not_after: iso(now + 30 * D), key: { type: 'RSA', bits: 1024, signature_algorithm: `sha1WithRSAEncryption${XSS}` } }),
  // Reinstated a day ago after a revocation for failed checks: probation started over then
  ca(5, 'Probe Root', { status: 'probationary', successful_verification_count: 12, created_at: iso(now - 3 * D),
                        probation_started_at: iso(now - 1.5 * D) }),
  ca(6, `Evil ${XSS}`, { ip_scope: 'unconstrained', name_constraints_dns: [`evil.example${XSS}`] }),
  // Healthy Root's previous certificate: re-enrolled as CA 1, so superseded (not listed)
  ca(7, 'Healthy Root', { status: 'superseded', superseded_by: 1, ip_scope: 'permitted', name_constraints_ip: ['192.0.2.0/24'] })
];
export const LISTED = CAS.filter(c => c.status === 'active' || c.status === 'probationary');

let pos = 0;
const entry = (caId, type, target, success, details, hoursAgo) => ({
  id: ++pos + 100, ca_id: caId, check_type: type, target, success, details,
  checked_at: iso(now - hoursAgo * H), nonce: '0f'.repeat(16), leaf_hash: 'ab'.repeat(32), tree_position: pos + 99,
  subject: CAS[caId - 1].subject, fingerprint_sha256: CAS[caId - 1].fingerprint_sha256
});
export const LOG = [
  entry(1, 'dns', 'healthy.example', true, `Verified [evidence sha256:${EVIDENCE(1)}]`, 1),
  entry(3, 'dns', 'failing.example', false, `TXT record not found at 2 of 3 resolvers [evidence sha256:${EVIDENCE(2)}]`, 2),
  entry(1, 'whois', '192.0.2.0/24', true, `Verified [evidence sha256:${EVIDENCE(3)}]`, 3),
  entry(2, 'dns', CAS[1].name_constraints_dns[0], true, `Verified [evidence sha256:${EVIDENCE(5)}]`, 3.5),
  entry(2, 'certificate_promoted', CAS[1].subject, true, 'Certificate promoted from probationary to active', 4),
  entry(6, 'certificate_revoked', CAS[5].subject, false, `Revoked after 3 consecutive failures ${XSS}`, 5),
  entry(5, 'certificate_added', CAS[4].subject, true, 'Certificate added to trust store', 6),
  entry(5, 'dns', 'probe.example', true, `Verified [evidence sha256:${EVIDENCE(4)}]`, 7),
  entry(7, 'certificate_superseded', CAS[6].subject, true, 'Certificate superseded by a reissue (CA 1)', 30),
  entry(1, 'certificate_reenrolled', CAS[0].subject, true, 'Re-enrolled from CA 7 (fingerprint sha256 7777)', 30),
  entry(7, 'dns', 'healthy.example', true, 'Verified', 40)
].sort((a, b) => b.id - a.id);

export const EVIDENCE_DOCS = {
  [EVIDENCE(1)]: { dnssec: { status: 'proven', detail: '_openauthority.healthy.example signed by healthy.example', weak_links: [{ zone: 'example', problem: 'RSA/SHA-1 (algorithm 7)' }] } },
  [EVIDENCE(2)]: { dnssec: { status: 'unsigned' } },
  [EVIDENCE(3)]: { type: 'rdap' },
  [EVIDENCE(4)]: { dnssec: { status: 'proven', detail: '_openauthority.probe.example signed by probe.example' } },
  [EVIDENCE(5)]: { dnssec: { status: 'unsigned' } }
};

// After the key transition (checkpoint 411): hybrid Ed25519 + ML-DSA-65 signatures, no P-256
const HYBRID = { ed25519: 'ZWQ=', 'ml-dsa-65': 'bWw=' };
export const TREE_HEAD = {
  version: '1.0.0', treeSize: 1230, rootHash: 'cd'.repeat(32), timestamp: iso(now - 20 * 60e3),
  signatures: HYBRID, canonicalization: 'RFC8785-JCS',
  previousSTH: 'bb'.repeat(32), checkpointId: 412, checkpointHash: 'ee'.repeat(32), currentTreeSize: 1234
};

export const CHECKPOINTS = [412, 411, 410].map((id, i) => ({
  id, tree_size: 1230 - i * 40, root_hash: 'cd'.repeat(32), timestamp: iso(now - (i + 1) * H),
  // 412: hybrid only; 411: the key transition, cross-signed with P-256; 410: P-256 only
  signature: i === 0 ? null : 'cw==', signatures: i < 2 ? HYBRID : null,
  previous_checkpoint_hash: 'bb'.repeat(32), checkpoint_hash: 'cc'.repeat(32),
  external_anchors: i === 2 ? [] : [{ type: 'rfc3161', timestamp: iso(now), proof: 'x' }],
  rekor_entry_uuid: i === 0 ? null : `24296fb24b8ad77a${i}`, rekor_log_index: i === 0 ? null : 555000 + i,
  consistency_proof: i < 2 ? { proof_version: 2, from_tree_size: 1190 - i * 40, to_tree_size: 1230 - i * 40,
    proof: { oldSize: 1190 - i * 40, newSize: 1230 - i * 40, oldRoot: 'aa'.repeat(32), newRoot: 'cd'.repeat(32), proof: ['11'.repeat(32), '22'.repeat(32)] } } : null,
  note: i === 0 ? `tlog.openauthority.dev\n1230\nzZ0=\n\n— tlog.openauthority.dev SIG${XSS}\n` : null
}));

export const HEALTH = {
  status: 'ok', timestamp: iso(now - 60e3),
  cron: [
    { step: 'validate', lastRunAt: iso(now - 10 * 60e3), lastSuccessAt: iso(now - 10 * 60e3), consecutiveFailures: 0 },
    { step: 'checkpoint', lastRunAt: iso(now - 10 * 60e3), lastSuccessAt: iso(now - 10 * 60e3), consecutiveFailures: 0 },
    { step: 'retry anchors', lastRunAt: iso(now - 10 * 60e3), lastSuccessAt: iso(now - 2 * H), consecutiveFailures: 2 },
    { step: 'backup', lastRunAt: iso(now - 5 * H), lastSuccessAt: iso(now - 5 * H), consecutiveFailures: 0 }
  ]
};

export const PUBLIC_KEY = {
  algorithm: 'ECDSA-P256', format: 'SPKI-Base64', publicKey: 'MFkw', tlogOrigin: 'tlog.openauthority.dev',
  noteVerifierKey: 'tlog.openauthority.dev+1808662d+AjBZ',
  logKeys: {
    algorithm: 'Ed25519+ML-DSA-65',
    ed25519: { publicKey: 'mXW+', format: 'raw, base64 (RFC 8032)', keyId: '35'.repeat(32) },
    'ml-dsa-65': { publicKey: 'zK7M', format: 'raw, base64 (FIPS 204)', keyId: 'b0'.repeat(32) },
    noteVerifierKey: `tlog.openauthority.dev+0d5d0b4a+AZl1${XSS}`
  },
  keyTransition: { checkpointId: 411, checkpointHash: 'cc'.repeat(32) }
};

export const PRECHECK = {
  ok: false, outcome: 'rejected',
  certificate: { subject: 'C=US, CN=New Root', fingerprintSha256: 'ab'.repeat(32), fingerprintSha512: 'cd'.repeat(64),
    notBefore: iso(now - D), notAfter: iso(now + 3650 * D), permittedDNS: ['new.example'], permittedIP: [] },
  dnsRecords: [{ domain: 'new.example', names: ['_openauthority.new.example', 'new.example'], type: 'TXT', value: `openauthority-ca-sha512=${'cd'.repeat(64)}` }],
  checks: [
    { check: 'parse', status: 'pass', message: 'A CA certificate with Name Constraints that bound every name type.' },
    { check: 'validity', status: 'pass', message: 'Valid for 10 years.' },
    { check: 'dns', target: 'new.example', status: 'fail', message: `TXT record not found ${XSS}`, fix: 'Publish the TXT record below, then check again.' },
    { check: 'dnssec', target: 'new.example', status: 'warn', message: 'The zone is not DNSSEC-signed.', fix: 'Sign the zone to make checks provable.' }
  ]
};

// Signed release (format 4): every active CA except Failing Root (stale) and Weak Root (left out)
const inRelease = [1, 2, 6];
export const RELEASE_ID = 9;
export const RELEASE_CERTS = inRelease.map(id => {
  const c = CAS[id - 1];
  return {
    ca_id: id, subject: c.subject, fingerprint_sha256: c.fingerprint_sha256, fingerprint_sha512: c.fingerprint_sha512,
    not_after: c.not_after, evidence_sha256: 'ee'.repeat(32), ip_scope: c.ip_scope,
    trust_purposes: c.name_constraints_email.length ? ['serverAuth', 'clientAuth', 'emailProtection'] : ['serverAuth', 'clientAuth'],
    dnssec: id === 1 ? { status: 'proven', domains: [{ domain: 'healthy.example', status: 'proven', weak_links: [{ zone: 'example', problem: 'RSA/SHA-1 (algorithm 7)' }] }] }
      // Evil Root's zone signs with ECDSA P-256: it validates, but is weak (OpenAuthority 3.0)
      : id === 6 ? { status: 'none', domains: [{ domain: c.name_constraints_dns[0], status: 'weak', weak_links: [{ zone: c.name_constraints_dns[0], problem: `ECDSA P-256 (algorithm 13) ${XSS}` }] }] }
      : { status: 'none', domains: [{ domain: c.name_constraints_dns[0], status: 'unsigned' }] }
  };
});
export const RELEASE_EXCLUDED = [
  { ca_id: 3, reason: 'Last successful check older than 48 hours' },
  { ca_id: 4, reason: `Verification stale ${XSS}` }
];

export const PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';
