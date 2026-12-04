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
  ca(5, 'Probe Root', { status: 'probationary', successful_verification_count: 12, created_at: iso(now - 3 * D) }),
  ca(6, `Evil ${XSS}`, { ip_scope: 'unconstrained', name_constraints_dns: [`evil.example${XSS}`] })
];

let pos = 0;
const entry = (caId, type, target, success, details, hoursAgo) => ({
  id: ++pos + 100, ca_id: caId, check_type: type, target, success, details,
  checked_at: iso(now - hoursAgo * H), nonce: 'n', leaf_hash: 'ab'.repeat(32), tree_position: pos + 99,
  subject: CAS[caId - 1].subject, fingerprint_sha256: CAS[caId - 1].fingerprint_sha256
});
export const LOG = [
  entry(1, 'dns', 'healthy.example', true, `Verified [evidence sha256:${EVIDENCE(1)}]`, 1),
  entry(3, 'dns', 'failing.example', false, `TXT record not found at 2 of 3 resolvers [evidence sha256:${EVIDENCE(2)}]`, 2),
  entry(1, 'whois', '192.0.2.0/24', true, `Verified [evidence sha256:${EVIDENCE(3)}]`, 3),
  entry(2, 'certificate_promoted', CAS[1].subject, true, 'Certificate promoted from probationary to active', 4),
  entry(6, 'certificate_revoked', CAS[5].subject, false, `Revoked after 3 consecutive failures ${XSS}`, 5),
  entry(5, 'certificate_added', CAS[4].subject, true, 'Certificate added to trust store', 6),
  entry(5, 'dns', 'probe.example', true, `Verified [evidence sha256:${EVIDENCE(4)}]`, 7)
].sort((a, b) => b.id - a.id);

export const EVIDENCE_DOCS = {
  [EVIDENCE(1)]: { dnssec: { status: 'proven', detail: '_openauthority.healthy.example signed by healthy.example' } },
  [EVIDENCE(2)]: { dnssec: { status: 'unsigned' } },
  [EVIDENCE(3)]: { type: 'rdap' },
  [EVIDENCE(4)]: { dnssec: { status: 'proven', detail: '_openauthority.probe.example signed by probe.example' } }
};

export const TREE_HEAD = {
  version: '1.0.0', treeSize: 1230, rootHash: 'cd'.repeat(32), timestamp: iso(now - 20 * 60e3),
  signature: 'sig', signatureAlgorithm: 'ECDSA-P256-SHA256', canonicalization: 'RFC8785-JCS',
  checkpointId: 412, checkpointHash: 'ee'.repeat(32), currentTreeSize: 1234
};

export const CHECKPOINTS = [412, 411, 410].map((id, i) => ({
  id, tree_size: 1230 - i * 40, root_hash: 'cd'.repeat(32), timestamp: iso(now - (i + 1) * H), signature: 's',
  previous_checkpoint_hash: 'p', checkpoint_hash: 'c',
  external_anchors: i === 2 ? [] : [{ type: 'rfc3161', timestamp: iso(now), proof: 'x' }],
  rekor_entry_uuid: i === 0 ? null : `24296fb24b8ad77a${i}`, rekor_log_index: i === 0 ? null : 555000 + i,
  consistency_proof: i < 2 ? {} : null
}));

// Signed release (format 4): every active CA except Failing Root (stale) and Weak Root (left out)
const inRelease = [1, 2, 6];
export const RELEASE_ID = 9;
export const RELEASE_CERTS = inRelease.map(id => {
  const c = CAS[id - 1];
  return {
    ca_id: id, subject: c.subject, fingerprint_sha256: c.fingerprint_sha256, fingerprint_sha512: c.fingerprint_sha512,
    not_after: c.not_after, evidence_sha256: 'ee'.repeat(32), ip_scope: c.ip_scope,
    trust_purposes: c.name_constraints_email.length ? ['serverAuth', 'clientAuth', 'emailProtection'] : ['serverAuth', 'clientAuth'],
    dnssec: id === 1 ? { status: 'proven', domains: [{ domain: 'healthy.example', status: 'proven' }] }
      : { status: 'none', domains: [{ domain: c.name_constraints_dns[0], status: 'unsigned' }] }
  };
});
export const RELEASE_EXCLUDED = [
  { ca_id: 3, reason: 'Last successful check older than 48 hours' },
  { ca_id: 4, reason: `Verification stale ${XSS}` }
];

export const PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';
