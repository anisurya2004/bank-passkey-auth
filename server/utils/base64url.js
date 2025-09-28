/**
 * Base64URL encoding/decoding utilities
 * WebAuthn uses base64url encoding (RFC 4648)
 */

const encode = (buffer) => {
  return buffer
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=/g, '');
};

const decode = (str) => {
  // Add padding if needed
  const padded = str + '==='.slice(0, (4 - str.length % 4) % 4);
  return Buffer.from(
    padded.replace(/-/g, '+').replace(/_/g, '/'),
    'base64'
  );
};

module.exports = {
  encode,
  decode
};
