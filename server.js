require('dotenv/config');
const express = require('express');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ---- In-memory data store ----
// DAY 2 TODO: swap this for real Selfie Check proofs from IDKit once
// access is approved. Right now `identityKey` is a stand-in for the
// nullifier hash a real World ID Selfie Check proof would return —
// same identityKey = same real human, by design of this mock.

const events = [
  { id: 'ethonline-2026', name: 'ETHOnline 2026', date: '2026-09-13' },
  { id: 'ethglobal-cannes-2026', name: 'ETHGlobal Cannes 2026', date: '2026-04-05' },
];

// attendance: { eventId: { identityHash: { timestamp, identityKeyMasked } } }
const attendance = {};
for (const e of events) attendance[e.id] = {};

function hashIdentity(identityKey) {
  return crypto.createHash('sha256').update(identityKey).digest('hex');
}

function maskIdentity(hash) {
  return `${hash.slice(0, 6)}…${hash.slice(-4)}`;
}

// ---- Routes ----

app.get('/api/events', (_req, res) => {
  res.json(events);
});

// Check in to an event. Body: { eventId, identityKey }
// identityKey stands in for a Selfie Check proof's nullifier hash.
app.post('/api/checkin', (req, res) => {
  const { eventId, identityKey } = req.body || {};

  if (!eventId || !identityKey) {
    return res.status(400).json({ error: 'eventId and identityKey are required' });
  }

  const event = events.find((e) => e.id === eventId);
  if (!event) {
    return res.status(404).json({ error: 'Unknown event' });
  }

  const hash = hashIdentity(identityKey);
  const eventRecords = attendance[eventId];

  if (eventRecords[hash]) {
    return res.status(409).json({
      error: 'duplicate',
      message: 'This verified human has already checked into this event.',
      record: eventRecords[hash],
    });
  }

  const record = {
    identityHash: hash,
    identityMasked: maskIdentity(hash),
    timestamp: new Date().toISOString(),
  };
  eventRecords[hash] = record;

  res.status(201).json({ event, record });
});

// Get the "passport" — every event a given identity has a verified stamp for.
app.get('/api/passport/:identityKey', (req, res) => {
  const hash = hashIdentity(req.params.identityKey);
  const stamps = [];

  for (const event of events) {
    const record = attendance[event.id][hash];
    if (record) {
      stamps.push({ event, record });
    }
  }

  res.json({ identityMasked: maskIdentity(hash), stamps });
});

// Public directory of verified attendees for one event (masked identities only).
app.get('/api/directory/:eventId', (req, res) => {
  const eventId = req.params.eventId;
  const event = events.find((e) => e.id === eventId);
  if (!event) return res.status(404).json({ error: 'Unknown event' });

  const records = Object.values(attendance[eventId]).sort(
    (a, b) => new Date(a.timestamp) - new Date(b.timestamp)
  );

  res.json({ event, count: records.length, records });
});

// Demo endpoint: simulates someone trying to claim a stamp WITHOUT going
// through Selfie Check at all. Always rejected — this exists purely to
// demonstrate that a stamp cannot be issued without a verified proof.
app.post('/api/fake-claim', (req, res) => {
  const { eventId } = req.body || {};
  const event = events.find((e) => e.id === eventId);
  if (!event) return res.status(404).json({ error: 'Unknown event' });

  res.status(403).json({
    error: 'no_proof',
    message: 'Rejected: no Selfie Check proof was provided. A stamp cannot be issued without verified human proof.',
  });
});

// ---- Real Selfie Check verification (server-side) ----
// DAY 2: once the frontend sends a real IDKit proof, this verifies it
// against World's servers before trusting it. Never trust a proof the
// client claims is valid without checking here first.
const WORLD_APP_ID = process.env.WORLD_APP_ID || 'app_23ecc48cc0a9c68dfa740469567e2855';

// ---- Relying Party request signing (required by World ID v4) ----
// Every verification request must be signed by the app's registered
// signer key before the frontend can open it. This key must NEVER be
// sent to the browser — signing happens here, server-side only.
const WORLD_RP_ID = process.env.WORLD_RP_ID || 'rp_573a48d108da2cab';
const WORLD_RP_SIGNING_KEY = process.env.WORLD_RP_SIGNING_KEY;

app.get('/api/rp-context', async (req, res) => {
  res.header('Access-Control-Allow-Origin', '*'); // temporary, for cross-port Vite test
  const { action } = req.query;
  if (!action) return res.status(400).json({ error: 'action query param is required' });
  if (!WORLD_RP_SIGNING_KEY) {
    return res.status(500).json({ error: 'WORLD_RP_SIGNING_KEY is not set in .env on the server' });
  }

  try {
    const { signRequest } = require('@worldcoin/idkit/signing');
    // Strip whitespace, surrounding quotes, and an optional 0x prefix.
    let cleanKey = WORLD_RP_SIGNING_KEY.trim();
    if ((cleanKey.startsWith('"') && cleanKey.endsWith('"')) || (cleanKey.startsWith("'") && cleanKey.endsWith("'"))) {
      cleanKey = cleanKey.slice(1, -1);
    }
    cleanKey = cleanKey.replace(/^0x/i, '');

    const invalidChars = cleanKey.match(/[^0-9a-fA-F]/g);
    if (invalidChars) {
      return res.status(500).json({
        error: 'signing_failed',
        message: `Key has ${cleanKey.length} characters after cleaning; found ${invalidChars.length} invalid (non-hex) character(s): ${[...new Set(invalidChars)].map((c) => JSON.stringify(c)).join(', ')}`,
      });
    }

    const signed = signRequest({ signingKeyHex: cleanKey, action });
    // IMPORTANT: the SDK expects snake_case field names and 'signature',
    // not the camelCase 'sig'/'createdAt'/'expiresAt' that signRequest()
    // returns. Sending the wrong names silently breaks internal SDK
    // parsing (manifests as a cryptic BigInt conversion error) and was
    // the actual root cause of every "generic_error" tonight.
    res.json({
      rp_id: WORLD_RP_ID,
      nonce: signed.nonce,
      created_at: signed.createdAt,
      expires_at: signed.expiresAt,
      signature: signed.sig,
    });
  } catch (err) {
    console.error('Failed to sign RP request:', err.message);
    res.status(500).json({ error: 'signing_failed', message: err.message });
  }
});

async function verifyWorldIdProof(proof, action) {
  const res = await fetch(`https://developer.worldcoin.org/api/v2/verify/${WORLD_APP_ID}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...proof, action }),
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.detail || 'World ID verification failed');
  }
  return data; // contains nullifier_hash on success
}

// Real check-in endpoint: expects a full IDKit proof object instead of
// a typed-in identityKey. Verifies with World, then reuses the same
// duplicate-check logic as the mock /api/checkin above.
app.post('/api/checkin-verified', async (req, res) => {
  const { eventId, proof, action } = req.body || {};
  if (!eventId || !proof) {
    return res.status(400).json({ error: 'eventId and proof are required' });
  }

  const event = events.find((e) => e.id === eventId);
  if (!event) return res.status(404).json({ error: 'Unknown event' });

  try {
    const verified = await verifyWorldIdProof(proof, action || `checkin-${eventId}`);
    const identityKey = verified.nullifier_hash;
    const hash = hashIdentity(identityKey);
    const eventRecords = attendance[eventId];

    if (eventRecords[hash]) {
      return res.status(409).json({
        error: 'duplicate',
        message: 'This verified human has already checked into this event.',
        record: eventRecords[hash],
      });
    }

    const record = {
      identityHash: hash,
      identityMasked: maskIdentity(hash),
      timestamp: new Date().toISOString(),
    };
    eventRecords[hash] = record;

    res.status(201).json({ event, record });
  } catch (err) {
    console.error('World ID verification failed:', err.message);
    res.status(403).json({ error: 'verification_failed', message: err.message });
  }
});

const PORT = process.env.PORT ? Number(process.env.PORT) : 3002;
app.listen(PORT, () => {
  console.log(`HackPass API running on http://localhost:${PORT}`);
});

