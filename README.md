# Bank Passkey Authentication System

A phishing-resistant multi-factor authentication system for banking using WebAuthn/FIDO2 Passkeys with dynamic transaction linking and risk-based authentication.

## Features

- **Phishing-resistant authentication**: Primary login and transaction approval use WebAuthn
- **Dynamic linking**: Transaction challenges include amount, payee, and nonce
- **Risk engine**: Heuristic-based risk assessment (device, time, amount)
- **Number-matching fallback**: 4-digit code verification for high-risk transactions
- **Secure sessions**: HttpOnly, Secure, SameSite cookies
- **HTTPS required**: Uses mkcert for local development

## Quick Start

### Prerequisites
- Node.js 18+
- mkcert for HTTPS certificates

### Setup

1. **Install mkcert and generate certificates**
   ```bash
   # Install mkcert (macOS)
   brew install mkcert
   # Or install via other methods: https://github.com/FiloSottile/mkcert

   # Install CA
   mkcert -install

   # Create certificate directory
   mkdir -p server/cert

   # Generate localhost certificates
   mkcert -key-file server/cert/localhost-key.pem -cert-file server/cert/localhost-cert.pem localhost
   ```

2. **Install dependencies**
   ```bash
   npm install
   cd server && npm install && cd ..
   ```

3. **Configure environment**
   ```bash
   cd server
   cp .env.example .env
   # Edit .env if needed (defaults should work)
   cd ..
   ```

4. **Start the server**
   ```bash
   npm start
   ```

5. **Access the application**
   Open https://localhost:3000 in your browser

## Manual Test Script

### Test Scenario 1: Low Risk Transaction
1. Open https://localhost:3000
2. Register a new user (e.g., "demo") and create a passkey
3. Login with the passkey
4. Make a payment: ₹100 to "ABC Pvt Ltd"
5. Should show LOW risk → direct passkey approval
6. Complete transaction with passkey

### Test Scenario 2: High Risk Transaction
1. After logging in, try a high-value transaction: ₹100000 to "XYZ Traders"
2. Should show HIGH risk → number-matching required
3. Enter the 4-digit code displayed
4. Complete transaction with passkey approval
5. Check database: `SELECT * FROM tx_audit;` should show approved=1

## Environment Variables

Create `server/.env`:
```
PORT=3000
RP_ID=localhost
ORIGIN=https://localhost:3000
NODE_ENV=development
```

## Database Schema

The app automatically creates these SQLite tables:

- **users**: User accounts
- **credentials**: WebAuthn credentials per user
- **sessions**: Active login sessions
- **tx_audit**: Transaction history and approval log

## API Endpoints

- `POST /api/register/start` - Start WebAuthn registration
- `POST /api/register/finish` - Complete WebAuthn registration
- `POST /api/auth/start` - Start WebAuthn authentication
- `POST /api/auth/finish` - Complete WebAuthn authentication
- `POST /api/txn/start` - Start transaction (returns WebAuthn options)
- `POST /api/txn/finish` - Complete transaction approval
- `POST /api/number-match/start` - Generate number-matching code
- `POST /api/number-match/verify` - Verify number-matching code
- `POST /api/logout` - End session

## Security Features

- **User Verification Required**: All WebAuthn ceremonies require user verification
- **Dynamic Transaction Linking**: Challenge includes SHA-256 of {amount, payee, nonce}
- **Risk-Based Authentication**: Triggers number-matching for high-risk scenarios
- **Secure Cookies**: HttpOnly, Secure, SameSite=Lax
- **HTTPS Only**: WebAuthn requires secure context

## Notes

- **Clear credentials**: Use browser dev tools → Application → Storage to clear WebAuthn credentials
- **Origin matching**: Ensure RP_ID and ORIGIN match your setup
- **Certificate trust**: mkcert automatically installs CA for localhost trust

## Future Work

- Mobile device-bound keys via native apps
- Attestation allow-list for specific authenticators
- Dockerfile + docker-compose setup
- Advanced fraud detection algorithms
- Account recovery mechanisms
