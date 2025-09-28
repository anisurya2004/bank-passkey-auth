const express = require('express');
const https = require('https');
const fs = require('fs');
const path = require('path');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
require('dotenv').config();

const db = require('./db');
const webauthn = require('./webauthn');
const risk = require('./risk');
const txn = require('./txn');

const app = express();

const PORT = Number(process.env.PORT || 3000);
const ORIGIN = process.env.ORIGIN || `https://localhost:${PORT}`;
const FRONT_ORIGIN = process.env.FRONT_ORIGIN || '';

/* ------------ helpers ------------ */
function toBufferFromAnyId(id) {
  if (Buffer.isBuffer(id)) return id;
  if (id && typeof id === 'object' && id.type === 'Buffer' && Array.isArray(id.data)) return Buffer.from(id.data);
  if (ArrayBuffer.isView(id)) return Buffer.from(id.buffer, id.byteOffset, id.byteLength);
  if (id instanceof ArrayBuffer) return Buffer.from(new Uint8Array(id));
  if (typeof id === 'string') {
    try { return Buffer.from(id, 'base64url'); } catch {}
    try { return Buffer.from(id, 'base64'); } catch {}
    return Buffer.from(id, 'utf8');
  }
  return null;
}
const toB64u = (buf) => Buffer.from(buf).toString('base64url');

function normalizeRegistrationCredential(cred) {
  if (!cred || !cred.response) return cred;
  const c = { ...cred, response: { ...cred.response } };
  c.id = typeof c.id === 'string' ? c.id : toB64u(toBufferFromAnyId(c.id));
  c.rawId = typeof c.rawId === 'string' ? c.rawId : toB64u(toBufferFromAnyId(c.rawId));
  c.response.clientDataJSON = typeof c.response.clientDataJSON === 'string'
    ? c.response.clientDataJSON
    : toB64u(toBufferFromAnyId(c.response.clientDataJSON));
  c.response.attestationObject = typeof c.response.attestationObject === 'string'
    ? c.response.attestationObject
    : toB64u(toBufferFromAnyId(c.response.attestationObject));
  return c;
}

/* ------------ security ------------ */
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      connectSrc: ["'self'"],
    },
  },
}));
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());

// CORS only if split origins
if (FRONT_ORIGIN) {
  app.use((req, res, next) => {
    res.header('Access-Control-Allow-Origin', FRONT_ORIGIN);
    res.header('Vary', 'Origin');
    res.header('Access-Control-Allow-Credentials', 'true');
    res.header('Access-Control-Allow-Headers', 'Content-Type');
    res.header('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    next();
  });
}

// serve demo UI & browser ESM
app.use(express.static(path.join(__dirname, '../web')));
app.use('/node_modules', express.static(path.join(__dirname, 'node_modules')));

/* ------------ state ------------ */
/**
 * Map<string, string | { expectedChallenge: string, txnId, amount, payee, nonce }>
 * - For reg/login: key = username, value = challenge string
 * - For txn: key = userId,   value = { expectedChallenge, ... }
 */
const currentChallenges = new Map();
const numberCodes = new Map(); // sessionId -> { code, expiresAt, txnData }

/* ------------ sessions ------------ */
const requireAuth = (req, res, next) => {
  const sid = req.cookies.sid;
  if (!sid) return res.status(401).json({ error: 'Not authenticated' });
  const session = db.getSession(sid);
  if (!session) return res.status(401).json({ error: 'Invalid session' });
  db.updateSessionLastSeen(sid);
  req.userId = session.user_id;
  req.sessionId = sid;
  next();
};

/* ------------ registration ------------ */
app.post('/api/register/start', async (req, res) => {
  try {
    const { username } = req.body || {};
    if (!username?.trim()) return res.status(400).json({ error: 'Username required' });

    let user = db.getUser(username);
    if (!user) user = db.createUser(username);

    const options = await webauthn.generateRegistrationOptions(user);
    if (!options?.challenge) {
      console.error('register/start: invalid options', options);
      return res.status(500).json({ error: 'Failed to generate registration options' });
    }
    currentChallenges.set(username, options.challenge);
    return res.json(options);
  } catch (err) {
    console.error('Registration start error:', err);
    return res.status(500).json({ error: 'Registration failed' });
  }
});

app.post('/api/register/finish', async (req, res) => {
  try {
    const { username, credential } = req.body || {};
    if (!username?.trim() || !credential) {
      return res.status(400).json({ error: 'Username and credential required' });
    }

    const expectedChallenge = currentChallenges.get(username);
    if (!expectedChallenge) return res.status(400).json({ error: 'No pending registration' });

    const user = db.getUser(username);
    if (!user) return res.status(400).json({ error: 'User not found' });

    const normalizedCred = normalizeRegistrationCredential(credential);

    const verification = await webauthn.verifyRegistrationResponse({
      credential: normalizedCred,
      expectedChallenge,
    });

    if (!verification.verified || !verification.registrationInfo) {
      return res.status(400).json({ error: 'Registration verification failed' });
    }

    const { credentialID, credentialPublicKey, counter, aaguid } = verification.registrationInfo;
    const transportsText = JSON.stringify(credential.response?.transports || []);
    db.createCredential(user.id, credentialID, credentialPublicKey, counter, aaguid, transportsText);

    // --- LOG: registration success (for demo/ppt) ---
    try {
      console.log(`[REGISTER] User=${user.username}, credID=${toB64u(credentialID)}, verified=${verification.verified}`);
    } catch (e) {
      console.log('[REGISTER] stored credential (unable to stringify credID)');
    }

    currentChallenges.delete(username);

    const after = db.getUserCredentials(user.id).map(c => toB64u(toBufferFromAnyId(c.credential_id)));
    console.log('Register finish → stored credIDs for', user.username, after);

    return res.json({ verified: true });
  } catch (err) {
    console.error('Registration finish error:', err);
    return res.status(500).json({ error: 'Registration failed' });
  }
});

/* ------------ authentication ------------ */
app.post('/api/auth/start', async (req, res) => {
  try {
    const { username } = req.body || {};
    if (!username?.trim()) return res.status(400).json({ error: 'Username required' });

    const user = db.getUser(username);
    if (!user) return res.status(400).json({ error: 'User not found' });

    const creds = db.getUserCredentials(user.id);
    if (!creds.length) return res.status(400).json({ error: 'No credentials found' });

    const options = await webauthn.generateAuthenticationOptions(creds);
    if (!options?.allowCredentials || !Array.isArray(options.allowCredentials) || !options.allowCredentials.length) {
      console.error('auth/start: invalid options for user=', user.username, options);
      return res.status(500).json({ error: 'Internal error generating WebAuthn options' });
    }

    currentChallenges.set(username, options.challenge);
    return res.json(options);
  } catch (err) {
    console.error('Authentication start error:', err);
    return res.status(500).json({ error: 'Authentication failed' });
  }
});

app.post('/api/auth/finish', async (req, res) => {
  try {
    const { username, credential } = req.body || {};
    if (!username?.trim() || !credential) {
      return res.status(400).json({ error: 'Username and credential required' });
    }

    const expectedChallenge = currentChallenges.get(username);
    if (!expectedChallenge) return res.status(400).json({ error: 'No pending authentication' });

    const user = db.getUser(username);
    if (!user) return res.status(400).json({ error: 'User not found' });

    const credIdBuf = toBufferFromAnyId(credential.rawId ?? credential.id);
    if (!credIdBuf) return res.status(400).json({ error: 'Bad credential rawId' });

    const userCreds = db.getUserCredentials(user.id);
    const storedCredential = userCreds.find(c => {
      const dbIdBuf = toBufferFromAnyId(c.credential_id);
      return dbIdBuf && Buffer.compare(dbIdBuf, credIdBuf) === 0;
    });
    if (!storedCredential) {
      console.error('Auth finish: client rawId=', toB64u(credIdBuf),
                    ' userCreds=', userCreds.map(c => toB64u(toBufferFromAnyId(c.credential_id))));
      return res.status(400).json({ error: 'Credential not found for user' });
    }

    const verification = await webauthn.verifyAuthenticationResponse({
      credential,
      expectedChallenge,
      storedCredential,
    });

    if (!verification.verified) {
      return res.status(400).json({ error: 'Authentication verification failed' });
    }

    db.updateCredentialCounter(
      toBufferFromAnyId(storedCredential.credential_id),
      verification.authenticationInfo.newCounter
    );

    // --- LOG: login success (for demo/ppt) ---
    try {
      console.log(`[LOGIN] User=${user.username}, verified=${verification.verified}, newCounter=${verification.authenticationInfo.newCounter}`);
    } catch (e) {
      console.log('[LOGIN] verification succeeded (unable to stringify details)');
    }

    const sessionId = require('crypto').randomBytes(32).toString('base64url');
    db.createSession(sessionId, user.id);
    res.cookie('sid', sessionId, {
      httpOnly: true,
      secure: true,
      sameSite: 'lax',
      maxAge: 24 * 60 * 60 * 1000,
      path: '/',
    });

    currentChallenges.delete(username);
    
    return res.json({ verified: true, userId: user.id });
  } catch (err) {
    console.error('Authentication finish error:', err);
    return res.status(500).json({ error: 'Authentication failed' });
  }
});

/* ------------ transaction signing + number match ------------ */
app.post('/api/txn/start', requireAuth, async (req, res) => {
  try {
    const { amount, payee } = req.body || {};
    if (!amount || !payee) return res.status(400).json({ error: 'Amount and payee required' });

    const riskLevel = risk.calculateRisk({ amount, payee, userId: req.userId });
    const txnId = db.createTransactionAudit(req.userId, amount, payee, riskLevel);

    if (riskLevel === 'HIGH') {
      const code = Math.floor(1000 + Math.random() * 9000).toString();
      const expiresAt = Date.now() + 2 * 60 * 1000;
      numberCodes.set(req.sessionId, { code, expiresAt, txnData: { txnId, amount, payee } });
      db.updateTransactionNumberCode(txnId, code, Math.floor(expiresAt / 1000));
      return res.json({ requiresNumberMatch: true, numberCode: code, riskLevel });
    }

    const creds = db.getUserCredentials(req.userId);
    if (!creds.length) return res.status(400).json({ error: 'No credentials found' });

    const nonce = require('crypto').randomBytes(16).toString('base64url');
    const txnChallengeBuf = txn.makeTxnChallenge({ amount, payee, nonce });

    // Generate options using our custom challenge buffer
    const options = await webauthn.generateAuthenticationOptions(creds, txnChallengeBuf);

    // ✅ Store the EXACT challenge that will be signed by the authenticator
    currentChallenges.set(req.userId, {
      expectedChallenge: options.challenge,  // take from options, not our own string
      txnId, amount, payee, nonce,
    });

    return res.json({ ...options, riskLevel });
  } catch (err) {
    console.error('Transaction start error:', err);
    return res.status(500).json({ error: 'Transaction start failed' });
  }
});

app.post('/api/number-match/start', requireAuth, (req, res) => {
  try {
    const codeData = numberCodes.get(req.sessionId);
    if (!codeData) return res.status(400).json({ error: 'No number matching required' });
    if (Date.now() > codeData.expiresAt) {
      numberCodes.delete(req.sessionId);
      return res.status(400).json({ error: 'Code expired' });
    }
    return res.json({
      numberCode: codeData.code,
      expiresIn: Math.max(0, codeData.expiresAt - Date.now()),
    });
  } catch (err) {
    console.error('Number match start error:', err);
    return res.status(500).json({ error: 'Number matching failed' });
  }
});

app.post('/api/number-match/verify', requireAuth, async (req, res) => {
  try {
    const { code } = req.body || {};
    if (!code) return res.status(400).json({ error: 'Code required' });
    const codeData = numberCodes.get(req.sessionId);
    if (!codeData) return res.status(400).json({ error: 'No number matching in progress' });
    if (Date.now() > codeData.expiresAt) {
      numberCodes.delete(req.sessionId);
      return res.status(400).json({ error: 'Code expired' });
    }
    if (code !== codeData.code) return res.status(400).json({ error: 'Invalid code' });

    const creds = db.getUserCredentials(req.userId);
    if (!creds.length) return res.status(400).json({ error: 'No credentials found' });

    const nonce = require('crypto').randomBytes(16).toString('base64url');
    const txnChallengeBuf = txn.makeTxnChallenge({
      amount: codeData.txnData.amount,
      payee: codeData.txnData.payee,
      nonce,
    });

    const options = await webauthn.generateAuthenticationOptions(creds, txnChallengeBuf);

    // ✅ Store the EXACT challenge string that will be signed
    currentChallenges.set(req.userId, {
      expectedChallenge: options.challenge,  // take from options
      txnId: codeData.txnData.txnId,
      amount: codeData.txnData.amount,
      payee: codeData.txnData.payee,
      nonce,
    });

    numberCodes.delete(req.sessionId);
    return res.json({ verified: true, webauthnOptions: options });
  } catch (err) {
    console.error('Number match verify error:', err);
    return res.status(500).json({ error: 'Number verification failed' });
  }
});

app.post('/api/txn/finish', requireAuth, async (req, res) => {
  try {
    const { credential } = req.body || {};
    if (!credential) return res.status(400).json({ error: 'Credential required' });

    const challengeData = currentChallenges.get(req.userId);
    if (!challengeData) return res.status(400).json({ error: 'No pending transaction' });

    const credIdBuf = toBufferFromAnyId(credential.rawId ?? credential.id);
    if (!credIdBuf) return res.status(400).json({ error: 'Bad credential rawId' });

    const userCreds = db.getUserCredentials(req.userId);
    const storedCredential = userCreds.find(c => {
      const dbIdBuf = toBufferFromAnyId(c.credential_id);
      return dbIdBuf && Buffer.compare(dbIdBuf, credIdBuf) === 0;
    });
    if (!storedCredential) {
      console.error('Txn finish: client rawId=', toB64u(credIdBuf),
                    ' userCreds=', userCreds.map(c => toB64u(toBufferFromAnyId(c.credential_id))));
      return res.status(400).json({ error: 'Credential not found for user' });
    }

    // ✅ Verify against the *exact* challenge we sent in options
    const verification = await webauthn.verifyAuthenticationResponse({
      credential,
      expectedChallenge: challengeData.expectedChallenge,
      storedCredential,
    });

    if (!verification.verified) {
      return res.status(400).json({ error: 'Transaction verification failed' });
    }

    db.updateCredentialCounter(
      toBufferFromAnyId(storedCredential.credential_id),
      verification.authenticationInfo.newCounter
    );

    db.approveTransaction(challengeData.txnId);

    // --- LOG: transaction approved (for demo/ppt) ---
    try {
      console.log(`[TRANSACTION] UserID=${req.userId}, amount=${challengeData.amount}, payee=${challengeData.payee}, verified=${verification.verified}, txnId=${challengeData.txnId}`);
    } catch (e) {
      console.log('[TRANSACTION] approved (unable to stringify details)');
    }

    currentChallenges.delete(req.userId);

    return res.json({
      verified: true,
      message: `Payment of ₹${challengeData.amount} to ${challengeData.payee} approved successfully`,
    });
  } catch (err) {
    console.error('Transaction finish error:', err);
    return res.status(500).json({ error: 'Transaction approval failed' });
  }
});

/* ------------ logout ------------ */
app.post('/api/logout', requireAuth, (req, res) => {
  try {
    db.deleteSession(req.sessionId);
    res.clearCookie('sid', { path: '/' });
    return res.json({ success: true });
  } catch (err) {
    console.error('Logout error:', err);
    return res.status(500).json({ error: 'Logout failed' });
  }
});

/* ------------ HTTPS ------------ */
try {
  const keyPath = path.join(__dirname, 'cert/localhost-key.pem');
  const certPath = path.join(__dirname, 'cert/localhost-cert.pem');
  const key = fs.readFileSync(keyPath, 'utf8');
  const cert = fs.readFileSync(certPath, 'utf8');
  https.createServer({ key, cert }, app).listen(PORT, () => {
    console.log(`🔐 Server on ${ORIGIN}`);
    console.log(`📋 Open ${ORIGIN} to access the demo UI`);
  });
} catch (e) {
  console.error('❌ Failed to start HTTPS server. Ensure certs exist at server/cert/ ...');
  console.error('   mkcert -install');
  console.error('   mkcert -key-file server/cert/localhost-key.pem -cert-file server/cert/localhost-cert.pem localhost');
  process.exit(1);
}
