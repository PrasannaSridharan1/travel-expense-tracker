const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const cookieSession = require('cookie-session');
const nodemailer = require('nodemailer');

const app = express();
app.set('trust proxy', 1); // Crucial for Vercel HTTPS reverse proxy

const IS_VERCEL = process.env.VERCEL === '1';
const DB_FILE = IS_VERCEL 
    ? path.join('/tmp', 'database.json') 
    : path.join(__dirname, '..', 'database.json');

const SMTP_USER = process.env.SMTP_USER || process.env.GMAIL_USER || '';
const SMTP_PASS = process.env.SMTP_PASS || process.env.GMAIL_PASS || '';
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'prasannasit83@gmail.com').trim().toLowerCase();
const CRON_SECRET = process.env.CRON_SECRET || 'cron-secret-key-12345';
const SESSION_SECRET = process.env.SESSION_SECRET || 'production-secret-travel-splitter-2026';

// Platform Limits
const MAX_GLOBAL_USERS = 15;
const MAX_TRIPS_PER_USER = 3;

const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
        user: SMTP_USER,
        pass: SMTP_PASS
    }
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
            const initial = { users: {}, trips: {} };
            fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2));
            return initial;
        }
        return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    } catch (err) {
        return { users: {}, trips: {} };
    }
}

function saveData(data) {
    try {
        fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2));
    } catch (err) {
        console.error('Data write error:', err);
    }
}

// --- STATELESS HMAC SIGNED TOKENS (For Vercel Serverless Reliability) ---
function createSignedToken(payload) {
    const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const signature = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
    return `${data}.${signature}`;
}

function verifySignedToken(token) {
    try {
        const [data, signature] = token.split('.');
        if (!data || !signature) return null;
        const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
        if (signature !== expectedSig) return null; // Signature mismatch / tampered
        const payload = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
        if (Date.now() > payload.expires) return null; // Expired token
        return payload;
    } catch (e) {
        return null;
    }
}

// --- VALIDATION HELPERS ---
const NAME_REGEX = /^[A-Za-z\s]{2,50}$/;
const AMOUNT_REGEX = /^\d+(\.\d{1,2})?$/;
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

function requireAdmin(req, res, next) {
    if (!req.session || !req.session.user || req.session.user.email.toLowerCase() !== ADMIN_EMAIL) {
        return res.status(403).json({ error: 'Access denied. Administrator privileges required.' });
    }
    next();
}

async function sendMail(to, subject, text, html) {
    if (!SMTP_USER || !SMTP_PASS) {
        console.log(`\n======================================================`);
        console.log(`[LOCAL DEV MODE - EMAIL NOT SENT]`);
        console.log(`To: ${to}`);
        console.log(`Subject: ${subject}`);
        console.log(`Text: ${text}`);
        console.log(`======================================================\n`);
        return true;
    }
    return transporter.sendMail({
        from: `"Travel Expense Splitter" <${SMTP_USER}>`,
        to,
        subject,
        text,
        html
    });
}

function touchUserActivity(email) {
    const db = loadData();
    if (db.users && db.users[email]) {
        db.users[email].lastActiveAt = new Date().toISOString();
        db.users[email].inactivityWarningSent = false;
        saveData(db);
    }
}

// Settlement algorithm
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

// Register (Cap at 15 users, stateless token)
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

    // Check Global 15 Users Limit
    const activeUsers = Object.values(db.users || {}).filter(u => u.isVerified);
    if (!db.users[cleanEmail] && activeUsers.length >= MAX_GLOBAL_USERS) {
        return res.status(403).json({ error: `Registration closed: The maximum platform limit of ${MAX_GLOBAL_USERS} users has been reached.` });
    }

    if (db.users[cleanEmail] && db.users[cleanEmail].isVerified) {
        return res.status(400).json({ error: 'An account with this email already exists. Please sign in.' });
    }

    // Stateless token valid for 24 hours
    const token = createSignedToken({
        email: cleanEmail,
        firstName: firstName.trim(),
        lastName: lastName.trim(),
        name: `${firstName.trim()} ${lastName.trim()}`,
        expires: Date.now() + 24 * 60 * 60 * 1000
    });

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
                <p>Please click below to verify your email address:</p>
                <p style="margin:20px 0;">
                    <a href="${verifyUrl}" style="background:#0070ad;color:white;padding:10px 18px;text-decoration:none;border-radius:4px;font-weight:bold;display:inline-block;">Verify Email</a>
                </p>
                <p style="font-size:0.85rem;color:#666;">Or copy this link: ${verifyUrl}</p>
            </div>`
        );
        res.json({ message: 'Verification link sent! Please check your email inbox to activate your account.' });
    } catch (err) {
        res.status(500).json({ error: 'Failed to send verification email.' });
    }
});

// Verification Callback (Works across ANY serverless container)
app.get('/api/auth/verify-account', (req, res) => {
    const { token } = req.query;
    if (!token) {
        return res.status(400).send(`
            <div style="font-family:sans-serif;text-align:center;padding:50px;">
                <h2 style="color:#dc3545;">Invalid Verification Link</h2>
                <p><a href="/" style="color:#0070ad;">Return to Login</a></p>
            </div>
        `);
    }

    const payload = verifySignedToken(token);
    if (!payload) {
        return res.status(400).send(`
            <div style="font-family:sans-serif;text-align:center;padding:50px;">
                <h2 style="color:#dc3545;">Invalid or Expired Verification Link</h2>
                <p>This verification link has expired (24h) or is invalid.</p>
                <br>
                <a href="/" style="color:#0070ad;">Return to Sign Up</a>
            </div>
        `);
    }

    const db = loadData();
    db.users = db.users || {};
    db.users[payload.email] = {
        firstName: payload.firstName,
        lastName: payload.lastName,
        name: payload.name,
        email: payload.email,
        isVerified: true,
        createdAt: db.users[payload.email]?.createdAt || new Date().toISOString(),
        lastActiveAt: new Date().toISOString(),
        inactivityWarningSent: false
    };
    saveData(db);

    res.send(`
        <div style="font-family:sans-serif;text-align:center;padding:50px;">
            <h2 style="color:#28a745;">✅ Email Verified Successfully!</h2>
            <p>Welcome, <strong>${payload.name}</strong>! Your account is active.</p>
            <p>You can now sign in using your 6-digit passcode.</p>
            <br>
            <a href="/" style="background:#0070ad;color:white;padding:10px 20px;text-decoration:none;border-radius:4px;font-weight:bold;">Log In to Travel Expense Tracker</a>
        </div>
    `);
});

// Send 6-Digit Passcode (Returns stateless signed token)
app.post('/api/auth/send-passcode', async (req, res) => {
    const { email } = req.body;
    if (!validateEmail(email)) {
        return res.status(400).json({ error: 'Please enter a valid email address.' });
    }

    const cleanEmail = email.trim().toLowerCase();
    const db = loadData();
    const user = (db.users || {})[cleanEmail];

    if (!user) {
        return res.status(404).json({ error: 'No account registered with this email. Please register first.' });
    }

    if (!user.isVerified) {
        return res.status(403).json({ error: 'Your account is not verified yet. Please check your inbox for the activation link.' });
    }

    const passcode = Math.floor(100000 + Math.random() * 900000).toString();

    // Create a stateless signed token valid for 10 minutes
    const challengeToken = createSignedToken({
        email: cleanEmail,
        code: passcode,
        expires: Date.now() + 10 * 60 * 1000
    });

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
        // Send challengeToken back to the browser client
        res.json({ message: 'Passcode sent to your email inbox!', challengeToken });
    } catch (err) {
        res.status(500).json({ error: 'Failed to send passcode email.' });
    }
});

    // Store signed token in session cookie (10 minutes expiry)
    req.session.loginChallenge = createSignedToken({
        email: cleanEmail,
        code: passcode,
        expires: Date.now() + 10 * 60 * 1000
    });

    try {
        await sendMail(
            cleanEmail,
            `Your Login Passcode: ${passcode}`,
            `Your 6-digit login passcode is: ${passcode}. It expires in 10 minutes.`,
            `<div style="font-family:sans-serif;padding:20px;max-width:450px;border:1px solid #e1e4e8;border-radius:6px;">
                <h3 style="color:#0070ad;">Travel Expense Splitter</h3>
                <p>Hello${user?.firstName ? ' ' + user.firstName : ''},</p>
                <p>Your 6-digit login passcode is:</p>
                <div style="font-size:28px;letter-spacing:6px;text-align:center;font-weight:bold;background:#f2f4f8;padding:12px;border-radius:4px;margin:15px 0;">
                    ${passcode}
                </div>
                <p style="font-size:0.85rem;color:#777;">Expires in 10 minutes.</p>
            </div>`
        );
        res.json({ message: 'Passcode sent to your email inbox!' });
    } catch (err) {
        res.status(500).json({ error: 'Failed to send passcode email.' });
    }
});

// Verify Passcode & Login using the challenge token
app.post('/api/auth/verify-passcode', (req, res) => {
    const { email, passcode, challengeToken } = req.body;
    const cleanEmail = (email || '').trim().toLowerCase();

    const tokenToVerify = challengeToken || (req.session && req.session.loginChallenge);
    if (!tokenToVerify) {
        return res.status(400).json({ error: 'Login session expired. Please request a new passcode.' });
    }

    const payload = verifySignedToken(tokenToVerify);
    if (!payload || payload.email !== cleanEmail || payload.code !== (passcode || '').trim()) {
        return res.status(400).json({ error: 'Invalid or expired 6-digit passcode.' });
    }

    const db = loadData();
    touchUserActivity(cleanEmail);

    const user = (db.users || {})[cleanEmail] || {
        name: cleanEmail.split('@')[0],
        email: cleanEmail,
        isVerified: true
    };

    req.session.user = { 
        email: user.email, 
        name: user.name, 
        firstName: user.firstName || user.name, 
        lastName: user.lastName || '',
        isAdmin: user.email.toLowerCase() === ADMIN_EMAIL 
    };
    res.json({ success: true, user: req.session.user });
});

// ================= TRIPS & EXPENSES (With 3-Group Limit) =================

app.get('/api/trips', requireAuth, (req, res) => {
    const db = loadData();
    const userEmail = req.session.user.email;
    const userTrips = Object.values(db.trips || {}).filter(trip =>
        trip.members.some(m => m.email.toLowerCase() === userEmail.toLowerCase())
    );
    res.json(userTrips);
});

// Create Trip with Limit of 3
app.post('/api/trips', requireAuth, (req, res) => {
    const { name } = req.body;
    if (!name || typeof name !== 'string' || name.trim().length === 0) {
        return res.status(400).json({ error: 'Valid trip name required.' });
    }

    const db = loadData();
    const userEmail = req.session.user.email.toLowerCase();

    const createdTripsCount = Object.values(db.trips || {}).filter(
        t => t.creator && t.creator.toLowerCase() === userEmail
    ).length;

    if (createdTripsCount >= MAX_TRIPS_PER_USER) {
        return res.status(403).json({ 
            error: `Group creation limit reached. You can only create a maximum of ${MAX_TRIPS_PER_USER} travel groups.` 
        });
    }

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

    touchUserActivity(userEmail);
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
    touchUserActivity(req.session.user.email);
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
    touchUserActivity(req.session.user.email);
    res.status(201).json({ success: true });
});

app.delete('/api/trips/:tripId/expenses/:expId', requireAuth, (req, res) => {
    const db = loadData();
    const trip = (db.trips || {})[req.params.tripId];
    if (!trip) return res.status(404).json({ error: 'Trip not found.' });

    trip.expenses = trip.expenses.filter(e => e.id !== req.params.expId);
    saveData(db);
    touchUserActivity(req.session.user.email);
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

// ================= ADMIN & INACTIVITY CLEANUP =================

app.get('/api/admin/users', requireAdmin, (req, res) => {
    const db = loadData();
    const trips = Object.values(db.trips || {});
    const now = Date.now();

    const userList = Object.values(db.users || {}).map(u => {
        const tripsCreated = trips.filter(t => t.creator && t.creator.toLowerCase() === u.email.toLowerCase()).length;
        const lastActiveTime = u.lastActiveAt ? new Date(u.lastActiveAt).getTime() : new Date(u.createdAt).getTime();
        const inactiveDays = Math.floor((now - lastActiveTime) / (1000 * 60 * 60 * 24));

        return {
            name: u.name,
            email: u.email,
            isVerified: u.isVerified,
            createdAt: u.createdAt,
            lastActiveAt: u.lastActiveAt,
            tripsCreated,
            inactiveDays,
            warningSent: !!u.inactivityWarningSent
        };
    });

    res.json({
        totalUsers: userList.length,
        verifiedUsers: userList.filter(u => u.isVerified).length,
        maxUsers: MAX_GLOBAL_USERS,
        maxTripsPerUser: MAX_TRIPS_PER_USER,
        users: userList
    });
});

app.delete('/api/admin/users/:email', requireAdmin, (req, res) => {
    const targetEmail = req.params.email.toLowerCase();
    if (targetEmail === ADMIN_EMAIL) {
        return res.status(400).json({ error: 'Cannot delete the administrator account.' });
    }

    const db = loadData();
    if (db.users && db.users[targetEmail]) {
        delete db.users[targetEmail];
        saveData(db);
        return res.json({ success: true, message: `User ${targetEmail} removed successfully.` });
    }
    res.status(404).json({ error: 'User not found.' });
});

async function executeInactivityJob() {
    const db = loadData();
    const now = Date.now();
    const ONE_MONTH_MS = 30 * 24 * 60 * 60 * 1000;
    const TWO_MONTHS_MS = 60 * 24 * 60 * 60 * 1000;

    const warned = [];
    const deleted = [];

    for (const email of Object.keys(db.users || {})) {
        if (email === ADMIN_EMAIL) continue;
        const user = db.users[email];
        const lastActive = user.lastActiveAt ? new Date(user.lastActiveAt).getTime() : new Date(user.createdAt).getTime();
        const diff = now - lastActive;

        if (diff >= TWO_MONTHS_MS) {
            delete db.users[email];
            Object.values(db.trips || {}).forEach(trip => {
                trip.members = trip.members.filter(m => m.email.toLowerCase() !== email.toLowerCase());
            });
            deleted.push(email);
        } else if (diff >= ONE_MONTH_MS && !user.inactivityWarningSent) {
            user.inactivityWarningSent = true;
            warned.push(email);

            await sendMail(
                email,
                'Important: Inactive Account Notice - Travel Expense Tracker',
                `Hello ${user.firstName},\n\nWe noticed you have not used your Travel Expense Tracker account for over 30 days. To free up resources, inactive accounts are automatically deleted after 60 days of inactivity.\n\nYour account will be deleted in 1 month if no activity is recorded. Simply log in to keep your account active!`,
                `<div style="font-family:sans-serif;padding:20px;border:1px solid #e1e4e8;border-radius:6px;max-width:500px;">
                    <h3 style="color:#d93025;">Inactive Account Notice</h3>
                    <p>Hello ${user.firstName},</p>
                    <p>You have not accessed your Travel Expense Tracker account for more than 30 days.</p>
                    <p style="color:#b06000;font-weight:bold;">Your account is scheduled for deletion in 30 days due to inactivity.</p>
                    <p>To keep your account and travel records active, simply sign in before that date.</p>
                </div>`
            );
        }
    }

    saveData(db);
    return { warned, deleted };
}

app.all('/api/admin/run-cleanup', async (req, res) => {
    const authHeader = req.headers['authorization'];
    const isCronAuth = authHeader === `Bearer ${CRON_SECRET}` || req.query.secret === CRON_SECRET;
    const isAdminUser = req.session && req.session.user && req.session.user.email.toLowerCase() === ADMIN_EMAIL;

    if (!isCronAuth && !isAdminUser) {
        return res.status(403).json({ error: 'Unauthorized to run cleanup job.' });
    }

    try {
        const result = await executeInactivityJob();
        res.json({ message: 'Cleanup job completed successfully.', ...result });
    } catch (err) {
        res.status(500).json({ error: 'Cleanup execution failed.', details: err.message });
    }
});

if (process.env.NODE_ENV !== 'production' && !IS_VERCEL) {
    const PORT = process.env.PORT || 3000;
    app.listen(PORT, () => {
        console.log(`Server running at http://localhost:${PORT}`);
    });
}

module.exports = app;