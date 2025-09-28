import { startRegistration, startAuthentication } from '/node_modules/@simplewebauthn/browser/esm/index.js';

class BankApp {
    constructor() {
        this.currentUser = null;
        this.pendingTransaction = null;
        this.init();
    }

    init() {
        // Bind event listeners
        document.getElementById('register-btn').addEventListener('click', () => this.register());
        document.getElementById('login-btn').addEventListener('click', () => this.login());
        document.getElementById('payment-btn').addEventListener('click', () => this.initiatePayment());
        document.getElementById('verify-number-btn').addEventListener('click', () => this.verifyNumberMatch());
        document.getElementById('logout-btn').addEventListener('click', () => this.logout());

        // Enter key handlers
        document.getElementById('register-username').addEventListener('keypress', (e) => {
            if (e.key === 'Enter') this.register();
        });
        document.getElementById('login-username').addEventListener('keypress', (e) => {
            if (e.key === 'Enter') this.login();
        });
        document.getElementById('number-input').addEventListener('keypress', (e) => {
            if (e.key === 'Enter') this.verifyNumberMatch();
        });

        this.showStatus('info', 'Ready to register or login', 'register-status');
    }

    async register() {
        const username = document.getElementById('register-username').value.trim();
        if (!username) {
            this.showStatus('error', 'Please enter a username', 'register-status');
            return;
        }

        try {
            this.setButtonLoading('register-btn', true);
            this.showStatus('info', 'Starting registration...', 'register-status');

            // Start registration
            const startResponse = await fetch('/api/register/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username })
            });

            const startResult = await startResponse.json();
            if (!startResponse.ok) {
                throw new Error(startResult.error || 'Registration start failed');
            }

            this.showStatus('info', 'Please use your authenticator...', 'register-status');

            // Start WebAuthn registration
            const credential = await startRegistration(startResult);

            // Finish registration
            const finishResponse = await fetch('/api/register/finish', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username, credential })
            });

            const finishResult = await finishResponse.json();
            if (!finishResponse.ok) {
                throw new Error(finishResult.error || 'Registration verification failed');
            }

            this.showStatus('success', `Registration successful! Account created for ${username}`, 'register-status');
            document.getElementById('register-username').value = '';

        } catch (error) {
            console.error('Registration error:', error);
            this.showStatus('error', `Registration failed: ${error.message}`, 'register-status');
        } finally {
            this.setButtonLoading('register-btn', false);
        }
    }

    async login() {
        const username = document.getElementById('login-username').value.trim();
        if (!username) {
            this.showStatus('error', 'Please enter a username', 'login-status');
            return;
        }

        try {
            this.setButtonLoading('login-btn', true);
            this.showStatus('info', 'Starting login...', 'login-status');

            // Start authentication
            const startResponse = await fetch('/api/auth/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username })
            });

            const startResult = await startResponse.json();
            if (!startResponse.ok) {
                throw new Error(startResult.error || 'Login start failed');
            }

            this.showStatus('info', 'Please use your authenticator...', 'login-status');

            // Start WebAuthn authentication
            const credential = await startAuthentication(startResult);

            // Finish authentication
            const finishResponse = await fetch('/api/auth/finish', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username, credential })
            });

            const finishResult = await finishResponse.json();
            if (!finishResponse.ok) {
                throw new Error(finishResult.error || 'Login verification failed');
            }

            this.currentUser = username;
            this.showLoggedInState();
            this.showStatus('success', `Login successful! Welcome ${username}`, 'login-status');

        } catch (error) {
            console.error('Login error:', error);
            this.showStatus('error', `Login failed: ${error.message}`, 'login-status');
        } finally {
            this.setButtonLoading('login-btn', false);
        }
    }

    async initiatePayment() {
        const amount = parseInt(document.getElementById('payment-amount').value);
        const payee = document.getElementById('payment-payee').value.trim();

        if (!amount || amount <= 0) {
            this.showStatus('error', 'Please enter a valid amount', 'payment-status');
            return;
        }

        if (!payee) {
            this.showStatus('error', 'Please enter payee name', 'payment-status');
            return;
        }

        try {
            this.setButtonLoading('payment-btn', true);
            this.showStatus('info', 'Initiating payment...', 'payment-status');

            // Start transaction
            const response = await fetch('/api/txn/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ amount, payee })
            });

            const result = await response.json();
            if (!response.ok) {
                throw new Error(result.error || 'Transaction start failed');
            }

            // Check if number matching is required (high risk)
            if (result.requiresNumberMatch) {
                this.showNumberMatch(result.numberCode, { amount, payee });
                this.showStatus('info', `HIGH RISK transaction detected. Risk level: ${result.riskLevel}`, 'payment-status');
            } else {
                // Low/medium risk - proceed directly to WebAuthn
                await this.completePaymentWithWebAuthn(result);
                this.showStatus('info', `Risk level: ${result.riskLevel}. Please use your authenticator...`, 'payment-status');
            }

        } catch (error) {
            console.error('Payment initiation error:', error);
            this.showStatus('error', `Payment failed: ${error.message}`, 'payment-status');
        } finally {
            this.setButtonLoading('payment-btn', false);
        }
    }

    async verifyNumberMatch() {
        const code = document.getElementById('number-input').value.trim();
        if (!code || code.length !== 4) {
            this.showStatus('error', 'Please enter the 4-digit code', 'payment-status');
            return;
        }

        try {
            this.setButtonLoading('verify-number-btn', true);
            this.showStatus('info', 'Verifying number...', 'payment-status');

            // Verify number matching code
            const response = await fetch('/api/number-match/verify', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ code })
            });

            const result = await response.json();
            if (!response.ok) {
                throw new Error(result.error || 'Number verification failed');
            }

            // Number verified - proceed to WebAuthn
            this.hideNumberMatch();
            await this.completePaymentWithWebAuthn(result.webauthnOptions);
            this.showStatus('info', 'Number verified! Please use your authenticator...', 'payment-status');

        } catch (error) {
            console.error('Number verification error:', error);
            this.showStatus('error', `Verification failed: ${error.message}`, 'payment-status');
        } finally {
            this.setButtonLoading('verify-number-btn', false);
        }
    }

    async completePaymentWithWebAuthn(webauthnOptions) {
        try {
            // Start WebAuthn authentication for transaction
            const credential = await startAuthentication(webauthnOptions);

            // Complete transaction
            const response = await fetch('/api/txn/finish', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ credential })
            });

            const result = await response.json();
            if (!response.ok) {
                throw new Error(result.error || 'Transaction completion failed');
            }

            this.showStatus('success', result.message, 'payment-status');
            this.clearPaymentForm();

        } catch (error) {
            console.error('Payment completion error:', error);
            this.showStatus('error', `Payment failed: ${error.message}`, 'payment-status');
        }
    }

    showNumberMatch(numberCode, txnData) {
        document.getElementById('display-number').textContent = numberCode;
        document.getElementById('number-match-section').style.display = 'block';
        document.getElementById('number-input').value = '';
        this.pendingTransaction = txnData;
    }

    hideNumberMatch() {
        document.getElementById('number-match-section').style.display = 'none';
        this.pendingTransaction = null;
    }

    async logout() {
        try {
            const response = await fetch('/api/logout', { method: 'POST' });
            const result = await response.json();

            this.currentUser = null;
            this.showLoggedOutState();
            this.showStatus('success', 'Logged out successfully', 'login-status');

        } catch (error) {
            console.error('Logout error:', error);
            this.showStatus('error', 'Logout failed', 'login-status');
        }
    }

    showLoggedInState() {
        document.getElementById('current-user').textContent = this.currentUser;
        document.getElementById('payment-section').style.display = 'block';
        document.getElementById('user-info').style.display = 'block';
        document.getElementById('register-section').style.display = 'none';
        document.getElementById('login-section').style.display = 'none';
    }

    showLoggedOutState() {
        document.getElementById('payment-section').style.display = 'none';
        document.getElementById('user-info').style.display = 'none';
        document.getElementById('register-section').style.display = 'block';
        document.getElementById('login-section').style.display = 'block';
        this.hideNumberMatch();
        this.clearPaymentForm();
    }

    clearPaymentForm() {
        document.getElementById('payment-amount').value = '';
        document.getElementById('payment-payee').value = '';
        this.hideNumberMatch();
    }

    showStatus(type, message, elementId) {
        const statusElement = document.getElementById(elementId);
        statusElement.className = `status ${type}`;
        statusElement.textContent = message;
        statusElement.style.display = 'block';

        // Auto-hide after 5 seconds for success messages
        if (type === 'success') {
            setTimeout(() => {
                statusElement.style.display = 'none';
            }, 5000);
        }
    }

    setButtonLoading(buttonId, loading) {
        const button = document.getElementById(buttonId);
        if (loading) {
            button.disabled = true;
            button.classList.add('loading');
        } else {
            button.disabled = false;
            button.classList.remove('loading');
        }
    }
}

// Initialize the app
document.addEventListener('DOMContentLoaded', () => {
    new BankApp();
});
