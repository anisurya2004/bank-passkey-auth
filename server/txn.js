const crypto = require('crypto');

/**
 * Create a transaction challenge by hashing {amount, payee, nonce}.
 * Dynamic linking: the challenge binds to specific transaction details.
 * NOTE: No timestamp here; freshness comes from a cryptographically random nonce.
 */
const makeTxnChallenge = ({ amount, payee, nonce }) => {
  // Canonicalize inputs
  const txnData = JSON.stringify({
    amount: Number(amount),
    payee: String(payee).trim(),
    nonce: String(nonce),
  });

  const hash = crypto.createHash('sha256');
  hash.update(txnData, 'utf8');
  return hash.digest(); // Buffer
};

module.exports = { makeTxnChallenge };