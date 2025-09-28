const Database = require('better-sqlite3');
const path = require('path');
const crypto = require('crypto');

const db = new Database(path.join(__dirname, 'bank.db'));

// Initialize database schema
const initDB = () => {
  // Users table
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
    )
  `);

  // Credentials table
  db.exec(`
    CREATE TABLE IF NOT EXISTS credentials (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id TEXT NOT NULL,
      credential_id BLOB UNIQUE NOT NULL,
      public_key BLOB NOT NULL,
      counter INTEGER NOT NULL DEFAULT 0,
      aaguid TEXT,
      transports TEXT,
      created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
      FOREIGN KEY (user_id) REFERENCES users(id)
    )
  `);

  // Sessions table
  db.exec(`
    CREATE TABLE IF NOT EXISTS sessions (
      sid TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
      last_seen_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
      FOREIGN KEY (user_id) REFERENCES users(id)
    )
  `);

  // Transaction audit table
  db.exec(`
    CREATE TABLE IF NOT EXISTS tx_audit (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id TEXT NOT NULL,
      amount INTEGER NOT NULL,
      payee TEXT NOT NULL,
      risk TEXT NOT NULL,
      number_code TEXT,
      number_expires_at INTEGER,
      approved INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
      FOREIGN KEY (user_id) REFERENCES users(id)
    )
  `);

  console.log('✅ Database initialized successfully');
};

// Initialize database on startup
initDB();

// Prepared statements
const stmts = {
  // Users
  createUser: db.prepare('INSERT INTO users (id, username) VALUES (?, ?)'),
  getUser: db.prepare('SELECT * FROM users WHERE username = ?'),
  getUserById: db.prepare('SELECT * FROM users WHERE id = ?'),

  // Credentials
  createCredential: db.prepare(`
    INSERT INTO credentials (user_id, credential_id, public_key, counter, aaguid, transports) 
    VALUES (?, ?, ?, ?, ?, ?)
  `),
  getUserCredentials: db.prepare('SELECT * FROM credentials WHERE user_id = ?'),
  getCredential: db.prepare('SELECT * FROM credentials WHERE credential_id = ?'),
  updateCredentialCounter: db.prepare('UPDATE credentials SET counter = ? WHERE credential_id = ?'),

  // Sessions
  createSession: db.prepare('INSERT INTO sessions (sid, user_id) VALUES (?, ?)'),
  getSession: db.prepare('SELECT * FROM sessions WHERE sid = ?'),
  updateSessionLastSeen: db.prepare('UPDATE sessions SET last_seen_at = strftime(\'%s\', \'now\') WHERE sid = ?'),
  deleteSession: db.prepare('DELETE FROM sessions WHERE sid = ?'),

  // Transactions
  createTransactionAudit: db.prepare(`
    INSERT INTO tx_audit (user_id, amount, payee, risk) 
    VALUES (?, ?, ?, ?)
  `),
  updateTransactionNumberCode: db.prepare(`
    UPDATE tx_audit SET number_code = ?, number_expires_at = ? WHERE id = ?
  `),
  approveTransaction: db.prepare('UPDATE tx_audit SET approved = 1 WHERE id = ?'),
  getTransaction: db.prepare('SELECT * FROM tx_audit WHERE id = ?')
};

// User operations
const createUser = (username) => {
  const id = crypto.randomBytes(16).toString('hex');
  stmts.createUser.run(id, username);
  return { id, username };
};

const getUser = (username) => {
  return stmts.getUser.get(username);
};

const getUserById = (id) => {
  return stmts.getUserById.get(id);
};

// Credential operations
const createCredential = (userId, credentialId, publicKey, counter, aaguid, transports) => {
  const transportsJson = JSON.stringify(transports || []);
  return stmts.createCredential.run(userId, credentialId, publicKey, counter, aaguid, transportsJson);
};

const getUserCredentials = (userId) => {
  const credentials = stmts.getUserCredentials.all(userId);
  return credentials.map(cred => ({
    ...cred,
    transports: JSON.parse(cred.transports || '[]')
  }));
};

const getCredential = (credentialId) => {
  const credential = stmts.getCredential.get(credentialId);
  if (credential) {
    credential.transports = JSON.parse(credential.transports || '[]');
  }
  return credential;
};

const updateCredentialCounter = (credentialId, counter) => {
  return stmts.updateCredentialCounter.run(counter, credentialId);
};

// Session operations
const createSession = (sessionId, userId) => {
  return stmts.createSession.run(sessionId, userId);
};

const getSession = (sessionId) => {
  return stmts.getSession.get(sessionId);
};

const updateSessionLastSeen = (sessionId) => {
  return stmts.updateSessionLastSeen.run(sessionId);
};

const deleteSession = (sessionId) => {
  return stmts.deleteSession.run(sessionId);
};

// Transaction operations
const createTransactionAudit = (userId, amount, payee, risk) => {
  const result = stmts.createTransactionAudit.run(userId, amount, payee, risk);
  return result.lastInsertRowid;
};

const updateTransactionNumberCode = (txnId, code, expiresAt) => {
  return stmts.updateTransactionNumberCode.run(code, expiresAt, txnId);
};

const approveTransaction = (txnId) => {
  return stmts.approveTransaction.run(txnId);
};

const getTransaction = (txnId) => {
  return stmts.getTransaction.get(txnId);
};


module.exports = {
  createUser,
  getUser,
  getUserById,
  createCredential,
  getUserCredentials,
  getCredential,
  updateCredentialCounter,
  createSession,
  getSession,
  updateSessionLastSeen,
  deleteSession,
  createTransactionAudit,
  updateTransactionNumberCode,
  approveTransaction,
  getTransaction
};
