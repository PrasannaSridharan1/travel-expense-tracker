const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const cookieSession = require('cookie-session');
const nodemailer = require('nodemailer');

const app = express();

const IS_VERCEL = process.env.VERCEL === '1';
const DB_FILE = IS_VERCEL 
    ? path.join('/tmp', 'database.json') 
    : path.join(__dirname, '..', 'database.json');

const SMTP_USER = process.env.SMTP_USER || process.env.GMAIL_USER || '';
const SMTP_PASS = process.env.SMTP_PASS || process.env.GMAIL_PASS || '';
const SMTP_HOST = process.env.SMTP_HOST || 'smtp.gmail.com';
const SMTP_PORT = Number(process.env.SMTP_PORT || 465);
const SMTP_SECURE = process.env.SMTP_SECURE
    ? process.env.SMTP_SECURE === 'true'
    : SMTP_PORT === 465;
const SMTP_FROM = process.env.SMTP_FROM || SMTP_USER;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

const transporter = nodemailer.createTransport({
    host: SMTP_HOST,
    port: SMTP_PORT,
    secure: SMTP_SECURE,
    auth: SMTP_USER && SMTP_PASS ? { user: SMTP_USER, pass: SMTP_PASS } : undefined
});

app.use(express.json());
app.use(express.static(path.join(__dirname, '..', 'public')));

app.use(cookieSession({
    name: 'session',
    keys: [SESSION_SECRET],
    maxAge: 30 * 24 * 60 * 60 * 1000,
    secure: IS_VERCEL,
    sameSite: 'lax'
}));

// --- PERSISTENCE ---
function loadData() {
    try {
        if (!fs.existsSync(DB_FILE)) {
            const initial = { users: {}, trips: {}, otps: {} };
            fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2));
            return initial;
        }
        return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    } catch (err) {
        return { users: {}, trips: {}, otps: {} };
    }
}

function saveData(data) {
    try {
        fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2));
    } catch (err) {
        console.error('Data write error:', err);
    }
}

// --- VALIDATION HELPERS ---
const NAME_REGEX = /^[A-Za-z\s]{2,50}$/;
const AMOUNT_REGEX = /^\d+(\.\d{1,2})?$/;
// Standard universal email regex supporting all TLDs and providers
const EMAIL_REGEX = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;

function validateName(name) {
    return typeof name === 'string' && NAME_REGEX.test(name.trim());
}

function validateAmount(amount) {
    const str = String(amount).trim();
    if (!AMOUNT_REGEX.test(str)) return false;
    const num = parseFloat(str);
    return !isNaN(num) && num > 0 && num <= 10000000;
}

function validateEmail(email) {
    return typeof email === 'string' && EMAIL_REGEX.test(email.trim().toLowerCase());
}

function getBaseUrl(req) {
    if (process.env.APP_URL) return process.env.APP_URL.replace(/\/$/, '');
    const protocol = req.headers['x-forwarded-proto'] || req.protocol || 'http';
    const host = req.headers['x-forwarded-host'] || req.headers.host;
    return `${protocol}://${host}`;
}

function requireAuth(req, res, next) {
    if (!req.session || !req.session.user) {
        return res.status(401).json({ error: 'Unauthorized. Please sign in.' });
    }
    next();
}

async function sendMail(to, subject, text, html) {
    if (!SMTP_USER || !SMTP_PASS) {
        const error = new Error('SMTP_USER/SMTP_PASS (or GMAIL_USER/GMAIL_PASS) must be configured to send email.');
        error.code = 'EMAIL_NOT_CONFIGURED';
        throw error;
    }

    return transporter.sendMail({
        from: SMTP_FROM.includes('<') ? SMTP_FROM : `"Travel Expense Splitter" <${SMTP_FROM}>`,
        to,
        subject,
        text,
        html
    });
}

function respondToMailError(res, err, message) {
    const notConfigured = err && err.code === 'EMAIL_NOT_CONFIGURED';
    console.error('[email] Delivery failed:', err && (err.code || err.name), err && err.message);
    return res.status(notConfigured ? 503 : 502).json({
        error: notConfigured
            ? 'Email delivery is not configured. Set SMTP_USER and SMTP_PASS in the server environment.'
            : message
    });
}

function calculateSettlements(balances) {
    const debtors = [];
    const creditors = [];

    Object.entries(balances).forEach(([person, net]) => {
        const rounded = Math.round(net * 100) / 100;
        if (rounded < -0.01) debtors.push({ person, amount: -rounded });
        else if (rounded > 0.01) creditors.push({ person, amount: rounded });
    });

    debtors.sort((a, b) => b.amount - a.amount);
    creditors.sort((a, b) => b.amount - a.amount);

    const settlements = [];
    let i = 0, j = 0;

    while (i < debtors.length && j < creditors.length) {
        const debt = debtors[i].amount;
        const credit = creditors[j].amount;
        const settled = Math.min(debt, credit);

        settlements.push({
            from: debtors[i].person,
            to: creditors[j].person,
            amount: settled.toFixed(2)
        });

        debtors[i].amount -= settled;
        creditors[j].amount -= settled;

        if (debtors[i].amount < 0.01) i++;
        if (creditors[j].amount < 0.01) j++;
    }

    return settlements;
}

// ================= AUTH API =================

// Register with Any Email
app.post('/api/auth/register', async (req, res) => {
    const { firstName, lastName, email } = req.body;

    if (!validateName(firstName)) {
        return res.status(400).json({ error: 'First name must contain only alphabets (2-50 characters).' });
    }
    if (!validateName(lastName)) {
        return res.status(400).json({ error: 'Last name must contain only alphabets (2-50 characters).' });
    }
    if (!validateEmail(email)) {
        return res.status(400).json({ error: 'Please enter a valid email address.' });
    }

    const cleanEmail = email.trim().toLowerCase();
    const db = loadData();

    if (db.users[cleanEmail] && db.users[cleanEmail].isVerified) {
        return res.status(400).json({ error: 'An account with this email already exists. Please sign in.' });
    }

    const token = crypto.randomBytes(24).toString('hex');
    db.users[cleanEmail] = {
        firstName: firstName.trim(),
        lastName: lastName.trim(),
        name: `${firstName.trim()} ${lastName.trim()}`,
        email: cleanEmail,
        isVerified: false,
        verifyToken: token,
        updatedAt: new Date().toISOString()
    };
    saveData(db);

    const baseUrl = getBaseUrl(req);
    const verifyUrl = `${baseUrl}/api/auth/verify-account?token=${token}`;

    try {
        await sendMail(
            cleanEmail,
            'Verify your Email - Travel Expense Tracker',
            `Click the link to verify your account: ${verifyUrl}`,
            `<div style="font-family:sans-serif;padding:20px;max-width:500px;border:1px solid #e1e4e8;border-radius:6px;">
                <h2 style="color:#0070ad;">Travel Expense Splitter</h2>
                <p>Hello ${firstName},</p>
                <p>Thank you for signing up. Please verify your email address to activate your account:</p>
                <p style="margin:20px 0;">
                    <a href="${verifyUrl}" style="background:#0070ad;color:white;padding:10px 18px;text-decoration:none;border-radius:4px;font-weight:bold;display:inline-block;">Verify Email Address</a>
                </p>
                <p style="font-size:0.85rem;color:#666;">Or copy this link: ${verifyUrl}</p>
            </div>`
        );
        res.json({ message: 'Verification link sent! Please check your email inbox to verify your account.' });
    } catch (err) {
        respondToMailError(res, err, 'Failed to send verification email. Please check server mailer settings.');
    }
});

// Verification Callback
app.get('/api/auth/verify-account', (req, res) => {
    const { token } = req.query;
    if (!token) return res.status(400).send('Invalid verification token');

    const db = loadData();
    const userEmail = Object.keys(db.users).find(email => db.users[email].verifyToken === token);

    if (!userEmail) {
        return res.status(400).send(`
            <div style="font-family:sans-serif;text-align:center;padding:50px;">
                <h2 style="color:#dc3545;">Invalid or Expired Verification Link</h2>
                <p><a href="/" style="color:#0070ad;">Return to Login</a></p>
            </div>
        `);
    }

    db.users[userEmail].isVerified = true;
    db.users[userEmail].verifyToken = null;
    saveData(db);

    res.send(`
        <div style="font-family:sans-serif;text-align:center;padding:50px;">
            <h2 style="color:#28a745;">Email Verified Successfully!</h2>
            <p>Your account (<strong>${userEmail}</strong>) is now active.</p>
            <p>You can now return to the app and sign in using your 6-digit passcode.</p>
            <br>
            <a href="/" style="background:#0070ad;color:white;padding:10px 20px;text-decoration:none;border-radius:4px;font-weight:bold;">Log In to Travel Expense Tracker</a>
        </div>
    `);
});

// Send 6-Digit Passcode to Any Verified Email
app.post('/api/auth/send-passcode', async (req, res) => {
    const { email } = req.body;
    if (!validateEmail(email)) {
        return res.status(400).json({ error: 'Please enter a valid email address.' });
    }

    const cleanEmail = email.trim().toLowerCase();
    const db = loadData();
    const user = db.users[cleanEmail];

    if (!user) {
        return res.status(404).json({ error: 'No account registered with this email. Please create an account first.' });
    }

    if (!user.isVerified) {
        return res.status(403).json({ error: 'Your account is not verified yet. Please check your inbox for the activation link.' });
    }

    const passcode = Math.floor(100000 + Math.random() * 900000).toString();
    db.otps = db.otps || {};
    db.otps[cleanEmail] = {
        code: passcode,
        expires: Date.now() + 10 * 60 * 1000
    };

    try {
        await sendMail(
            cleanEmail,
            `Your Login Passcode: ${passcode}`,
            `Your 6-digit login passcode is: ${passcode}. It expires in 10 minutes.`,
            `<div style="font-family:sans-serif;padding:20px;max-width:450px;border:1px solid #e1e4e8;border-radius:6px;">
                <h3 style="color:#0070ad;">Travel Expense Splitter</h3>
                <p>Hello ${user.firstName},</p>
                <p>Your 6-digit login passcode is:</p>
                <div style="font-size:28px;letter-spacing:6px;text-align:center;font-weight:bold;background:#f2f4f8;padding:12px;border-radius:4px;margin:15px 0;">
                    ${passcode}
                </div>
                <p style="font-size:0.85rem;color:#777;">Expires in 10 minutes.</p>
            </div>`
        );
        saveData(db);
        res.json({ message: 'Passcode sent to your email inbox!' });
    } catch (err) {
        respondToMailError(res, err, 'Failed to send passcode email.');
    }
});

// Verify Passcode
app.post('/api/auth/verify-passcode', (req, res) => {
    const { email, passcode } = req.body;
    const cleanEmail = (email || '').trim().toLowerCase();

    const db = loadData();
    const record = (db.otps || {})[cleanEmail];

    if (!record || record.code !== (passcode || '').trim() || Date.now() > record.expires) {
        return res.status(400).json({ error: 'Invalid or expired 6-digit passcode.' });
    }

    delete db.otps[cleanEmail];
    saveData(db);

    const user = db.users[cleanEmail];
    req.session.user = { email: user.email, name: user.name, firstName: user.firstName, lastName: user.lastName };
    res.json({ success: true, user: req.session.user });
});

app.get('/api/auth/me', (req, res) => {
    res.json({ user: req.session ? req.session.user : null });
});

app.post('/api/auth/logout', (req, res) => {
    req.session = null;
    res.json({ success: true });
});

// ================= TRIPS & EXPENSES =================

app.get('/api/trips', requireAuth, (req, res) => {
    const db = loadData();
    const userEmail = req.session.user.email;
    const userTrips = Object.values(db.trips || {}).filter(trip =>
        trip.members.some(m => m.email.toLowerCase() === userEmail.toLowerCase())
    );
    res.json(userTrips);
});

app.post('/api/trips', requireAuth, (req, res) => {
    const { name } = req.body;
    if (!name || typeof name !== 'string' || name.trim().length === 0) {
        return res.status(400).json({ error: 'Valid trip name required.' });
    }

    const db = loadData();
    const tripId = 'trip_' + Date.now();
    const newTrip = {
        id: tripId,
        name: name.trim().substring(0, 100),
        creator: req.session.user.email,
        inviteCode: crypto.randomBytes(4).toString('hex'),
        members: [{ name: req.session.user.name, email: req.session.user.email }],
        expenses: []
    };

    db.trips = db.trips || {};
    db.trips[tripId] = newTrip;
    saveData(db);
    res.status(201).json(newTrip);
});

app.get('/api/trips/:id', requireAuth, (req, res) => {
    const db = loadData();
    const trip = (db.trips || {})[req.params.id];
    if (!trip) return res.status(404).json({ error: 'Trip not found.' });

    const balances = {};
    trip.members.forEach(m => (balances[m.name] = 0));

    trip.expenses.forEach(exp => {
        const total = parseFloat(exp.amount);
        balances[exp.paidBy] = (balances[exp.paidBy] || 0) + total;
        Object.entries(exp.splits).forEach(([member, share]) => {
            balances[member] = (balances[member] || 0) - parseFloat(share);
        });
    });

    const settlements = calculateSettlements(balances);
    res.json({ trip, balances, settlements });
});

app.post('/api/trips/join', requireAuth, (req, res) => {
    const { inviteCode } = req.body;
    const db = loadData();
    const trip = Object.values(db.trips || {}).find(t => t.inviteCode === inviteCode);

    if (!trip) return res.status(404).json({ error: 'Invalid invite link.' });

    const exists = trip.members.some(m => m.email.toLowerCase() === req.session.user.email.toLowerCase());
    if (!exists) {
        trip.members.push({ name: req.session.user.name, email: req.session.user.email });
        saveData(db);
    }
    res.json({ message: 'Joined trip successfully', tripId: trip.id });
});

app.post('/api/trips/:id/expenses', requireAuth, (req, res) => {
    const { id, datetime, paidBy, amount, category, description, splitType, splits } = req.body;

    if (!validateAmount(amount)) {
        return res.status(400).json({ error: 'Amount must be a positive number with at most 2 decimal places (e.g. 1500.50).' });
    }
    if (!datetime || !paidBy || !category || !splits || typeof splits !== 'object') {
        return res.status(400).json({ error: 'All expense fields are required.' });
    }

    const numAmount = parseFloat(parseFloat(amount).toFixed(2));
    const db = loadData();
    const trip = (db.trips || {})[req.params.id];
    if (!trip) return res.status(404).json({ error: 'Trip not found.' });

    const totalSplit = Object.values(splits).reduce((a, b) => a + parseFloat(b || 0), 0);
    if (Math.abs(totalSplit - numAmount) > 0.05) {
        return res.status(400).json({ error: 'Sum of splits must equal the total expense amount.' });
    }

    const payload = {
        id: id || ('exp_' + Date.now()),
        datetime,
        paidBy: String(paidBy),
        amount: numAmount,
        category: String(category).substring(0, 50),
        description: description ? String(description).substring(0, 200) : '',
        splitType: splitType === 'custom' ? 'custom' : 'equal',
        splits
    };

    if (id) {
        const idx = trip.expenses.findIndex(e => e.id === id);
        if (idx !== -1) trip.expenses[idx] = payload;
    } else {
        trip.expenses.push(payload);
    }

    saveData(db);
    res.status(201).json({ success: true });
});

app.delete('/api/trips/:tripId/expenses/:expId', requireAuth, (req, res) => {
    const db = loadData();
    const trip = (db.trips || {})[req.params.tripId];
    if (!trip) return res.status(404).json({ error: 'Trip not found.' });

    trip.expenses = trip.expenses.filter(e => e.id !== req.params.expId);
    saveData(db);
    res.json({ success: true });
});

function escapeCSV(val) {
    if (val === null || val === undefined) return '""';
    return `"${String(val).replace(/"/g, '""')}"`;
}

app.get('/api/trips/:id/export', requireAuth, (req, res) => {
    const db = loadData();
    const trip = (db.trips || {})[req.params.id];
    if (!trip) return res.status(404).send('Trip not found');

    const headers = ['#', 'Date & Time', 'Category', 'Description', 'Paid By', 'Amount (INR)', 'Split Breakdown'];
    const rows = trip.expenses.map((exp, index) => {
        const breakdown = Object.entries(exp.splits).map(([m, s]) => `${m}: ₹${s}`).join('; ');
        return [
            index + 1,
            exp.datetime.replace('T', ' '),
            exp.category,
            exp.description || '-',
            exp.paidBy,
            exp.amount.toFixed(2),
            breakdown
        ].map(escapeCSV).join(',');
    });

    const csvContent = '\uFEFF' + [headers.map(escapeCSV).join(','), ...rows].join('\r\n');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${trip.name.replace(/\s+/g, '_')}_Expenses.csv"`);
    res.send(csvContent);
});

if (process.env.NODE_ENV !== 'production' && !IS_VERCEL) {
    const PORT = process.env.PORT || 3000;
    app.listen(PORT, () => {
        console.log(`Server running at http://localhost:${PORT}`);
    });
}

module.exports = app;
