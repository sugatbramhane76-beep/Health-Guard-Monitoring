
require("dotenv").config();

const express = require("express");
const helmet = require("helmet");
const Database = require("better-sqlite3");
const webpush = require("web-push");

const crypto = require("crypto");
const path = require("path");

const app = express();

const PORT = Number(process.env.PORT || 3000);
const DB_FILE = process.env.DB_FILE || "./healthguard.sqlite";

app.use(helmet({
    contentSecurityPolicy: false
}));

app.use(express.json({ limit: "1mb" }));

// Serve your HealthGuard frontend from the public folder.
app.use(express.static(path.join(__dirname, "public")));

// --------------------------------------------------
// DATABASE
// --------------------------------------------------

const db = new Database(DB_FILE);

db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    phone TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    expires_at INTEGER NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS medicines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    dosage TEXT DEFAULT '',
    reminder_time TEXT NOT NULL,
    days TEXT DEFAULT '[]',
    start_date TEXT DEFAULT '',
    end_date TEXT DEFAULT '',
    timezone TEXT DEFAULT 'Asia/Kolkata',
    active INTEGER DEFAULT 1,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS push_subscriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    endpoint TEXT NOT NULL,
    subscription_json TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, endpoint),
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS reminder_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    medicine_id INTEGER NOT NULL,
    scheduled_date TEXT NOT NULL,
    scheduled_time TEXT NOT NULL,
    sent_at TEXT DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(medicine_id, scheduled_date, scheduled_time),
    FOREIGN KEY(medicine_id) REFERENCES medicines(id) ON DELETE CASCADE
);
`);

// --------------------------------------------------
// WEB PUSH CONFIGURATION
// --------------------------------------------------

const VAPID_PUBLIC_KEY = process.env.VAPID_PUBLIC_KEY;
const VAPID_PRIVATE_KEY = process.env.VAPID_PRIVATE_KEY;
const VAPID_EMAIL = process.env.VAPID_EMAIL || "mailto:admin@example.com";

const pushEnabled = Boolean(
    VAPID_PUBLIC_KEY &&
    VAPID_PRIVATE_KEY
);

if (pushEnabled) {
    webpush.setVapidDetails(
        VAPID_EMAIL,
        VAPID_PUBLIC_KEY,
        VAPID_PRIVATE_KEY
    );

    console.log("Web Push: ENABLED");
} else {
    console.warn(
        "Web Push is not configured. Add VAPID keys to your .env file."
    );
}

// --------------------------------------------------
// PASSWORD SECURITY
// --------------------------------------------------

function hashPassword(password, salt) {
    return crypto.scryptSync(
        password,
        salt,
        64
    ).toString("hex");
}

function verifyPassword(password, salt, savedHash) {
    const calculated = Buffer.from(
        hashPassword(password, salt),
        "hex"
    );

    const saved = Buffer.from(savedHash, "hex");

    return (
        calculated.length === saved.length &&
        crypto.timingSafeEqual(calculated, saved)
    );
}

// --------------------------------------------------
// SESSION HELPERS
// --------------------------------------------------

function createToken() {
    return crypto.randomBytes(48).toString("hex");
}

function hashToken(token) {
    return crypto
        .createHash("sha256")
        .update(token)
        .digest("hex");
}

function createSession(userId) {
    const token = createToken();
    const tokenHash = hashToken(token);

    const expiresAt =
        Date.now() + (30 * 24 * 60 * 60 * 1000);

    db.prepare(`
        INSERT INTO sessions (user_id, token_hash, expires_at)
        VALUES (?, ?, ?)
    `).run(userId, tokenHash, expiresAt);

    return token;
}

// --------------------------------------------------
// AUTHENTICATION MIDDLEWARE
// --------------------------------------------------

function authenticate(req, res, next) {
    const header = req.headers.authorization || "";

    const token = header.startsWith("Bearer ")
        ? header.slice(7)
        : "";

    if (!token) {
        return res.status(401).json({
            success: false,
            message: "Please log in first."
        });
    }

    const tokenHash = hashToken(token);

    const session = db.prepare(`
        SELECT
            sessions.user_id,
            users.name,
            users.phone
        FROM sessions
        JOIN users ON users.id = sessions.user_id
        WHERE sessions.token_hash = ?
        AND sessions.expires_at > ?
    `).get(tokenHash, Date.now());

    if (!session) {
        return res.status(401).json({
            success: false,
            message: "Session expired. Please log in again."
        });
    }

    req.user = {
        id: session.user_id,
        name: session.name,
        phone: session.phone
    };

    req.tokenHash = tokenHash;

    next();
}

// --------------------------------------------------
// VALIDATION HELPERS
// --------------------------------------------------

function validPhone(phone) {
    return /^[6-9]\d{9}$/.test(String(phone || ""));
}

function validTime(time) {
    return /^([01]\d|2[0-3]):[0-5]\d$/.test(
        String(time || "")
    );
}

function validTimezone(timezone) {
    try {
        new Intl.DateTimeFormat("en-US", {
            timeZone: timezone
        });
        return true;
    } catch {
        return false;
    }
}

function validDate(date) {
    if (!date) return true;

    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
        return false;
    }

    const parsed = new Date(`${date}T00:00:00Z`);

    return (
        !Number.isNaN(parsed.getTime()) &&
        parsed.toISOString().slice(0, 10) === date
    );
}

function getMedicineInput(body) {
    const name = String(body.name || "").trim();
    const dosage = String(body.dosage || "").trim();

    const reminderTime = String(
        body.reminder_time || body.time || ""
    );

    const timezone = String(
        body.timezone || "Asia/Kolkata"
    );

    let days = body.days || [];

    if (!Array.isArray(days)) {
        throw new Error("Days must be an array.");
    }

    days = [...new Set(days.map(Number))];

    if (
        days.some(day =>
            !Number.isInteger(day) ||
            day < 0 ||
            day > 6
        )
    ) {
        throw new Error("Invalid reminder days.");
    }

    const startDate = String(body.start_date || "");
    const endDate = String(body.end_date || "");

    if (!name || name.length > 150) {
        throw new Error("Enter a valid medicine name.");
    }

    if (dosage.length > 100) {
        throw new Error("Dosage is too long.");
    }

    if (!validTime(reminderTime)) {
        throw new Error("Time must use HH:MM format.");
    }

    if (!validTimezone(timezone)) {
        throw new Error("Invalid timezone.");
    }

    if (!validDate(startDate) || !validDate(endDate)) {
        throw new Error("Invalid start or end date.");
    }

    if (startDate && endDate && endDate < startDate) {
        throw new Error("End date cannot be before start date.");
    }

    return {
        name,
        dosage,
        reminder_time: reminderTime,
        days,
        start_date: startDate,
        end_date: endDate,
        timezone
    };
}

// --------------------------------------------------
// HEALTH CHECK
// --------------------------------------------------

app.get("/api/health", (req, res) => {
    res.json({
        success: true,
        service: "HealthGuard Backend",
        database: "Connected",
        push: pushEnabled,
        time: new Date().toISOString()
    });
});

// --------------------------------------------------
// REGISTER
// --------------------------------------------------

app.post("/api/auth/register", (req, res) => {
    try {
        const name = String(req.body.name || "").trim();
        const phone = String(req.body.phone || "").trim();
        const password = String(req.body.password || "");

        if (!name || name.length > 100) {
            return res.status(400).json({
                success: false,
                message: "Enter a valid name."
            });
        }

        if (!validPhone(phone)) {
            return res.status(400).json({
                success: false,
                message: "Enter a valid 10-digit Indian mobile number."
            });
        }

        if (password.length < 8 || password.length > 128) {
            return res.status(400).json({
                success: false,
                message: "Password must contain 8–128 characters."
            });
        }

        const existing = db.prepare(`
            SELECT id FROM users WHERE phone = ?
        `).get(phone);

        if (existing) {
            return res.status(409).json({
                success: false,
                message: "This mobile number is already registered."
            });
        }

        const salt = crypto.randomBytes(32).toString("hex");
        const passwordHash = hashPassword(password, salt);

        const result = db.prepare(`
            INSERT INTO users (
                name,
                phone,
                password_hash,
                password_salt
            )
            VALUES (?, ?, ?, ?)
        `).run(name, phone, passwordHash, salt);

        const token = createSession(Number(result.lastInsertRowid));

        res.status(201).json({
            success: true,
            message: "Registration successful.",
            token,
            user: {
                id: Number(result.lastInsertRowid),
                name,
                phone
            }
        });

    } catch (error) {
        console.error("Register error:", error);

        res.status(500).json({
            success: false,
            message: "Registration failed."
        });
    }
});

// --------------------------------------------------
// LOGIN
// --------------------------------------------------

app.post("/api/auth/login", (req, res) => {
    try {
        const phone = String(req.body.phone || "").trim();
        const password = String(req.body.password || "");

        const user = db.prepare(`
            SELECT * FROM users WHERE phone = ?
        `).get(phone);

        if (
            !user ||
            !verifyPassword(
                password,
                user.password_salt,
                user.password_hash
            )
        ) {
            return res.status(401).json({
                success: false,
                message: "Incorrect mobile number or password."
            });
        }

        const token = createSession(user.id);

        res.json({
            success: true,
            message: "Login successful.",
            token,
            user: {
                id: user.id,
                name: user.name,
                phone: user.phone
            }
        });

    } catch (error) {
        console.error("Login error:", error);

        res.status(500).json({
            success: false,
            message: "Login failed."
        });
    }
});

// --------------------------------------------------
// CURRENT USER
// --------------------------------------------------

app.get("/api/auth/me", authenticate, (req, res) => {
    res.json({
        success: true,
        user: req.user
    });
});

// --------------------------------------------------
// LOGOUT
// --------------------------------------------------

app.post("/api/auth/logout", authenticate, (req, res) => {
    db.prepare(`
        DELETE FROM sessions WHERE token_hash = ?
    `).run(req.tokenHash);

    res.json({
        success: true,
        message: "Logged out successfully."
    });
});

// --------------------------------------------------
// GET MEDICINES
// --------------------------------------------------

app.get("/api/medicines", authenticate, (req, res) => {
    const medicines = db.prepare(`
        SELECT * FROM medicines
        WHERE user_id = ?
        ORDER BY id DESC
    `).all(req.user.id);

    res.json({
        success: true,
        medicines: medicines.map(medicine => ({
            ...medicine,
            days: JSON.parse(medicine.days || "[]"),
            active: Boolean(medicine.active)
        }))
    });
});

// --------------------------------------------------
// ADD MEDICINE
// --------------------------------------------------

app.post("/api/medicines", authenticate, (req, res) => {
    try {
        const medicine = getMedicineInput(req.body);

        const result = db.prepare(`
            INSERT INTO medicines (
                user_id,
                name,
                dosage,
                reminder_time,
                days,
                start_date,
                end_date,
                timezone
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
            req.user.id,
            medicine.name,
            medicine.dosage,
            medicine.reminder_time,
            JSON.stringify(medicine.days),
            medicine.start_date,
            medicine.end_date,
            medicine.timezone
        );

        res.status(201).json({
            success: true,
            message: "Medicine reminder saved.",
            medicine: {
                id: Number(result.lastInsertRowid),
                ...medicine,
                active: true
            }
        });

    } catch (error) {
        res.status(400).json({
            success: false,
            message: error.message
        });
    }
});

// --------------------------------------------------
// UPDATE MEDICINE
// --------------------------------------------------

app.patch("/api/medicines/:id", authenticate, (req, res) => {
    try {
        const id = Number(req.params.id);

        if (!Number.isInteger(id) || id <= 0) {
            return res.status(400).json({
                success: false,
                message: "Invalid medicine ID."
            });
        }

        const existing = db.prepare(`
            SELECT * FROM medicines
            WHERE id = ? AND user_id = ?
        `).get(id, req.user.id);

        if (!existing) {
            return res.status(404).json({
                success: false,
                message: "Medicine not found."
            });
        }

        const medicine = getMedicineInput({
            ...existing,
            ...req.body,
            days: req.body.days ?? JSON.parse(existing.days)
        });

        const active = req.body.active === undefined
            ? existing.active
            : (req.body.active ? 1 : 0);

        db.prepare(`
            UPDATE medicines SET
                name = ?,
                dosage = ?,
                reminder_time = ?,
                days = ?,
                start_date = ?,
                end_date = ?,
                timezone = ?,
                active = ?
            WHERE id = ? AND user_id = ?
        `).run(
            medicine.name,
            medicine.dosage,
            medicine.reminder_time,
            JSON.stringify(medicine.days),
            medicine.start_date,
            medicine.end_date,
            medicine.timezone,
            active,
            id,
            req.user.id
        );

        res.json({
            success: true,
            message: "Medicine updated."
        });

    } catch (error) {
        res.status(400).json({
            success: false,
            message: error.message
        });
    }
});

// --------------------------------------------------
// DELETE MEDICINE
// --------------------------------------------------

app.delete("/api/medicines/:id", authenticate, (req, res) => {
    const id = Number(req.params.id);

    const result = db.prepare(`
        DELETE FROM medicines
        WHERE id = ? AND user_id = ?
    `).run(id, req.user.id);

    if (!result.changes) {
        return res.status(404).json({
            success: false,
            message: "Medicine not found."
        });
    }

    res.json({
        success: true,
        message: "Medicine deleted."
    });
});

// --------------------------------------------------
// GET VAPID PUBLIC KEY
// --------------------------------------------------

app.get("/api/push/public-key", (req, res) => {
    if (!pushEnabled) {
        return res.status(503).json({
            success: false,
            message: "Push notifications are not configured."
        });
    }

    res.json({
        success: true,
        publicKey: VAPID_PUBLIC_KEY
    });
});

// --------------------------------------------------
// SAVE PUSH SUBSCRIPTION
// --------------------------------------------------

app.post("/api/push/subscribe", authenticate, (req, res) => {
    try {
        if (!pushEnabled) {
            return res.status(503).json({
                success: false,
                message: "Push notifications are not configured."
            });
        }

        const subscription = req.body;

        if (
            !subscription ||
            typeof subscription.endpoint !== "string" ||
            !subscription.endpoint.startsWith("https://") ||
            !subscription.keys ||
            typeof subscription.keys.p256dh !== "string" ||
            typeof subscription.keys.auth !== "string"
        ) {
            return res.status(400).json({
                success: false,
                message: "Invalid push subscription."
            });
        }

        db.prepare(`
            INSERT INTO push_subscriptions (
                user_id,
                endpoint,
                subscription_json
            )
            VALUES (?, ?, ?)
            ON CONFLICT(user_id, endpoint)
            DO UPDATE SET
                subscription_json = excluded.subscription_json
        `).run(
            req.user.id,
            subscription.endpoint,
            JSON.stringify(subscription)
        );

        res.json({
            success: true,
            message: "Push subscription saved."
        });

    } catch (error) {
        console.error("Subscription error:", error);

        res.status(500).json({
            success: false,
            message: "Could not save push subscription."
        });
    }
});

// --------------------------------------------------
// REMOVE PUSH SUBSCRIPTION
// --------------------------------------------------

app.delete("/api/push/subscribe", authenticate, (req, res) => {
    const endpoint = String(req.body.endpoint || "");

    db.prepare(`
        DELETE FROM push_subscriptions
        WHERE user_id = ? AND endpoint = ?
    `).run(req.user.id, endpoint);

    res.json({
        success: true,
        message: "Push subscription removed."
    });
});

// --------------------------------------------------
// TIMEZONE HELPERS
// --------------------------------------------------

function getLocalDateTime(timezone) {
    const parts = new Intl.DateTimeFormat("en-GB", {
        timeZone: timezone,
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        weekday: "short",
        hourCycle: "h23"
    }).formatToParts(new Date());

    const values = {};

    for (const part of parts) {
        values[part.type] = part.value;
    }

    const weekdays = {
        Sun: 0,
        Mon: 1,
        Tue: 2,
        Wed: 3,
        Thu: 4,
        Fri: 5,
        Sat: 6
    };

    return {
        date: `${values.year}-${values.month}-${values.day}`,
        time: `${values.hour}:${values.minute}`,
        day: weekdays[values.weekday]
    };
}

// --------------------------------------------------
// BACKGROUND MEDICINE REMINDER SCHEDULER
// --------------------------------------------------

async function checkMedicineReminders() {
    if (!pushEnabled) return;

    try {
        const medicines = db.prepare(`
            SELECT
                medicines.*,
                users.name AS user_name
            FROM medicines
            JOIN users ON users.id = medicines.user_id
            WHERE medicines.active = 1
        `).all();

        for (const medicine of medicines) {
            try {
                const local = getLocalDateTime(
                    medicine.timezone || "Asia/Kolkata"
                );

                // Only send at the configured minute.
                if (local.time !== medicine.reminder_time) {
                    continue;
                }

                // Date range check.
                if (
                    medicine.start_date &&
                    local.date < medicine.start_date
                ) {
                    continue;
                }

                if (
                    medicine.end_date &&
                    local.date > medicine.end_date
                ) {
                    continue;
                }

                // Empty days means every day.
                const days = JSON.parse(medicine.days || "[]");

                if (
                    days.length > 0 &&
                    !days.includes(local.day)
                ) {
                    continue;
                }

                // Avoid duplicate reminders for the same minute.
                const alreadySent = db.prepare(`
                    SELECT id FROM reminder_log
                    WHERE medicine_id = ?
                    AND scheduled_date = ?
                    AND scheduled_time = ?
                `).get(
                    medicine.id,
                    local.date,
                    local.time
                );

                if (alreadySent) {
                    continue;
                }

                const subscriptions = db.prepare(`
                    SELECT id, subscription_json
                    FROM push_subscriptions
                    WHERE user_id = ?
                `).all(medicine.user_id);

                if (!subscriptions.length) {
                    continue;
                }

                const payload = JSON.stringify({
                    title: "HealthGuard Medicine Reminder",
                    body: `Hi ${medicine.user_name}, it's time for ${medicine.name}${medicine.dosage ? " — " + medicine.dosage : ""}.`,
                    tag: `medicine-${medicine.id}-${local.date}-${local.time}`,
                    url: "/",
                    medicineId: medicine.id,
                    time: medicine.reminder_time
                });

                let delivered = false;

                for (const item of subscriptions) {
                    try {
                        const subscription = JSON.parse(
                            item.subscription_json
                        );

                        await webpush.sendNotification(
                            subscription,
                            payload,
                            {
                                TTL: 60 * 60
                            }
                        );

                        delivered = true;

                    } catch (error) {
                        console.error(
                            "Push delivery error:",
                            error.statusCode || error.message
                        );

                        // Remove expired or invalid subscriptions.
                        if (
                            error.statusCode === 404 ||
                            error.statusCode === 410
                        ) {
                            db.prepare(`
                                DELETE FROM push_subscriptions
                                WHERE id = ?
                            `).run(item.id);
                        }
                    }
                }

                if (delivered) {
                    try {
                        db.prepare(`
                            INSERT INTO reminder_log (
                                medicine_id,
                                scheduled_date,
                                scheduled_time
                            )
                            VALUES (?, ?, ?)
                        `).run(
                            medicine.id,
                            local.date,
                            local.time
                        );
                    } catch (error) {
                        // A duplicate insert is harmless.
                        if (!String(error.message).includes("UNIQUE")) {
                            throw error;
                        }
                    }

                    console.log(
                        `Reminder sent: ${medicine.name} at ${local.time}`
                    );
                }

            } catch (error) {
                console.error(
                    `Medicine ${medicine.id} scheduler error:`,
                    error.message
                );
            }
        }

    } catch (error) {
        console.error("Reminder scheduler error:", error);
    }
}

// Check every 15 seconds.
setInterval(checkMedicineReminders, 15000);

// Also check immediately when the backend starts.
checkMedicineReminders();

// --------------------------------------------------
// CLEAN UP EXPIRED SESSIONS
// --------------------------------------------------

setInterval(() => {
    try {
        db.prepare(`
            DELETE FROM sessions WHERE expires_at <= ?
        `).run(Date.now());
    } catch (error) {
        console.error("Session cleanup error:", error);
    }
}, 60 * 60 * 1000);

// --------------------------------------------------
// ERROR HANDLER
// --------------------------------------------------

app.use((error, req, res, next) => {
    console.error("Server error:", error);

    res.status(500).json({
        success: false,
        message: "Internal server error."
    });
});

// --------------------------------------------------
// START SERVER
// --------------------------------------------------

app.listen(PORT, "0.0.0.0", () => {
    console.log("------------------------------------");
    console.log("       HEALTHGUARD SERVER");
    console.log("------------------------------------");
    console.log(`Server: http://localhost:${PORT}`);
    console.log(`Database: ${DB_FILE}`);
    console.log(`Push notifications: ${pushEnabled ? "ON" : "OFF"}`);
    console.log("Medicine scheduler: ACTIVE");
    console.log("------------------------------------");
});

// Graceful shutdown.
function shutdown() {
    console.log("Shutting down HealthGuard...");

    try {
        db.close();
    } finally {
        process.exit(0);
    }
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
