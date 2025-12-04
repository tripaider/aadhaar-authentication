require('dotenv').config();
const express = require('express');
const axios = require('axios');

const app = express();
const PORT = 5000;

app.use(express.json());

// --- Sandbox API Credentials from .env ---
const { SANDBOX_BASE_URL, SANDBOX_API_KEY, SANDBOX_API_SECRET } = process.env;

// A simple in-memory storage for the token (for demonstration)
// In a real app, you might use a more robust cache or database.
let cachedToken = {
    value: null,
    expiry: 0
};

/**
 * Generates a new JWT access token from Sandbox API.
 */
async function getAuthToken() {
    // Check if the cached token is still valid (e.g., within 5 minutes of expiry)
    if (cachedToken.value && cachedToken.expiry > Date.now() + 300000) {
        return cachedToken.value;
    }

    try {
        const response = await axios.post(`${SANDBOX_BASE_URL}/authenticate`, {}, {
            headers: {
                'x-api-key': SANDBOX_API_KEY,
                'x-api-secret': SANDBOX_API_SECRET,
                'Content-Type': 'application/json'
            }
        });

        const token = response.data.data.access_token;
        // Assuming the token is valid for 24 hours (86400 seconds)
        cachedToken = {
            value: token,
            // Set expiry time slightly before actual expiry for safety (e.g., 23 hours)
            expiry: Date.now() + (23 * 60 * 60 * 1000)
        };

        console.log('New JWT Token Generated.');
        return token;
    } catch (error) {
        console.error('Authentication Error:', error.response ? error.response.data : error.message);
        throw new Error('Failed to authenticate with Sandbox API.');
    }
}

// Global middleware to attach the JWT token to all requests
app.use(async (req, res, next) => {
    try {
        const token = await getAuthToken();
        req.sandboxToken = token; // Attach the token for use in route handlers
        next();
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Start the server
app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
});
// ... (Continued from server.js) ...

/**
 * POST /api/aadhaar/generate-otp
 * Request body: { "aadhaar_number": "123456789012" }
 */
app.post('/api/aadhaar/generate-otp', async (req, res) => {
    const { aadhaar_number } = req.body;

    if (!aadhaar_number) {
        return res.status(400).json({ message: 'Aadhaar number is required.' });
    }

    const payload = {
        "@entity": "in.co.sandbox.kyc.aadhaar.okyc.otp.request",
        aadhaar_number: aadhaar_number,
        consent: "Y", // User consent is mandatory
        reason: "KYC Verification for new account opening" // Mandatory reason
    };

    try {
        const response = await axios.post(`${SANDBOX_BASE_URL}/kyc/aadhaar/okyc/otp`, payload, {
            headers: {
                'Authorization': `Bearer ${req.sandboxToken}`,
                'x-api-key': SANDBOX_API_KEY,
                'Content-Type': 'application/json'
            }
        });

        // The key 'reference_id' is crucial for the next step (Verify OTP)
        const reference_id = response.data.data.reference_id;

        res.json({
            message: 'OTP sent successfully. Please proceed to verify.',
            reference_id: reference_id,
            sandbox_response: response.data
        });
    } catch (error) {
        console.error('Generate OTP Error:', error.response ? error.response.data : error.message);
        res.status(error.response?.status || 500).json({
            error: 'Failed to generate OTP',
            details: error.response?.data || 'Server error'
        });
    }
});
// ... (Continued from server.js) ...

/**
 * POST /api/aadhaar/verify-otp
 * Request body: { "reference_id": "1234567", "otp": "987654" }
 */
app.post('/api/aadhaar/verify-otp', async (req, res) => {
    const { reference_id, otp } = req.body;

    if (!reference_id || !otp) {
        return res.status(400).json({ message: 'Reference ID and OTP are required.' });
    }

    const payload = {
        "@entity": "in.co.sandbox.kyc.aadhaar.okyc",
        reference_id: reference_id,
        otp: otp
    };

    try {
        const response = await axios.post(`${SANDBOX_BASE_URL}/kyc/aadhaar/okyc/otp/verify`, payload, {
            headers: {
                'Authorization': `Bearer ${req.sandboxToken}`,
                'x-api-key': SANDBOX_API_KEY,
                'Content-Type': 'application/json'
            }
        });

        const verificationData = response.data.data;

        if (verificationData.status === 'VALID') {
            res.json({
                status: 'success',
                message: 'Aadhaar verified successfully.',
                details: {
                    name: verificationData.name,
                    date_of_birth: verificationData.date_of_birth,
                    gender: verificationData.gender,
                    full_address: verificationData.full_address,
                    // Only return necessary details for your application
                }
            });
        } else {
            res.status(400).json({
                status: 'failure',
                message: verificationData.message || 'OTP verification failed.',
                details: verificationData
            });
        }
    } catch (error) {
        console.error('Verify OTP Error:', error.response ? error.response.data : error.message);
        res.status(error.response?.status || 500).json({
            error: 'Failed to verify OTP',
            details: error.response?.data || 'Server error'
        });
    }
});