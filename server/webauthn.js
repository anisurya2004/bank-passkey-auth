const crypto = require('crypto');
const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} = require('@simplewebauthn/server');

const RP_ID = process.env.RP_ID || 'localhost';
const ORIGIN = process.env.ORIGIN || 'https://localhost:3000';

/* ----------------- helpers ----------------- */
function toBuf(x) {
  if (Buffer.isBuffer(x)) return x;
  if (x && typeof x === 'object' && x.type === 'Buffer' && Array.isArray(x.data)) return Buffer.from(x.data);
  if (ArrayBuffer.isView(x)) return Buffer.from(x.buffer, x.byteOffset, x.byteLength);
  if (x instanceof ArrayBuffer) return Buffer.from(new Uint8Array(x));
  if (typeof x === 'string') {
    try { return Buffer.from(x, 'base64url'); } catch {}
    try { return Buffer.from(x, 'base64'); } catch {}
    return Buffer.from(x, 'utf8');
  }
  return x;
}
const toB64u = (buf) => Buffer.from(buf).toString('base64url');

// v13: userID must be BufferSource (<=64 bytes). Hash if longer.
function userIdToBuffer(userId) {
  const raw = typeof userId === 'string' ? Buffer.from(userId, 'utf8') : toBuf(userId);
  return raw.length <= 64 ? raw : crypto.createHash('sha256').update(raw).digest();
}

/* ----------------- Registration ----------------- */
async function generateRegistrationOptionsForUser(user) {
  const userID = userIdToBuffer(user.id); // BufferSource (NOT string)
  const options = await generateRegistrationOptions({
    rpName: 'Secure Bank',
    rpID: RP_ID,
    userID,
    userName: user.username,
    userDisplayName: user.username,
    attestationType: 'none',
    authenticatorSelection: {
      userVerification: 'required',
      residentKey: 'preferred',
      requireResidentKey: false,
    },
    excludeCredentials: [],
  });
  return options;
}

async function verifyRegistrationResponseForUser({ credential, expectedChallenge }) {
  return await verifyRegistrationResponse({
    response: credential,
    expectedChallenge,
    expectedOrigin: ORIGIN,
    expectedRPID: RP_ID,
    requireUserVerification: true,
  });
}

/* ----------------- Authentication ----------------- */
async function generateAuthenticationOptionsForCredentials(credentials, customChallenge = null) {
  // v13 expects allowCredentials[].id to be a BASE64URL STRING (not Buffer)
  const allowCredentials = credentials.map((cred) => {
    const idB64u = typeof cred.credential_id === 'string'
      ? cred.credential_id
      : toB64u(toBuf(cred.credential_id));
    const transports = Array.isArray(cred.transports)
      ? cred.transports
      : (typeof cred.transports === 'string'
          ? (() => { try { return JSON.parse(cred.transports); } catch { return []; } })()
          : []);
    return { id: idB64u, type: 'public-key', transports };
  });

  const base = {
    rpID: RP_ID,
    allowCredentials,
    userVerification: 'required',
  };

  const opts = customChallenge
    ? { ...base, challenge: customChallenge.toString('base64url') } // txn-signing path
    : base;                                                         // normal login

  return await generateAuthenticationOptions(opts);
}

async function verifyAuthenticationResponseForCredential({ credential, expectedChallenge, storedCredential }) {
  return await verifyAuthenticationResponse({
    response: credential,
    expectedChallenge,
    expectedOrigin: ORIGIN,
    expectedRPID: RP_ID,
    authenticator: {
      credentialID: toBuf(storedCredential.credential_id),     // Buffer for verifier
      credentialPublicKey: toBuf(storedCredential.public_key), // Buffer for verifier
      counter: storedCredential.counter,
      transports: Array.isArray(storedCredential.transports)
        ? storedCredential.transports
        : (typeof storedCredential.transports === 'string'
            ? (() => { try { return JSON.parse(storedCredential.transports); } catch { return []; } })()
            : []),
    },
    requireUserVerification: true,
  });
}

module.exports = {
  generateRegistrationOptions: generateRegistrationOptionsForUser,
  verifyRegistrationResponse: verifyRegistrationResponseForUser,
  generateAuthenticationOptions: generateAuthenticationOptionsForCredentials,
  verifyAuthenticationResponse: verifyAuthenticationResponseForCredential,
};
