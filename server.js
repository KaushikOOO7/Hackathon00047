// server.js - full backend with analytics (dummy fill), QR, auto-approval, penalties cron
require('dotenv').config();
const express = require('express');
const path = require('path');
const pool = require('./db');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const QRCode = require('qrcode');
const cron = require('node-cron');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const PORT = process.env.PORT || 3001;
const JWT_SECRET = process.env.JWT_SECRET || 'verysecret';

// helper
const ok = (res, data = {}) => res.json({ success: true, ...data });
const err = (res, status = 500, message = 'Server error') =>
    res.status(status).json({ success: false, error: message });

/* --------------------------------------------------------
      DATABASE SCHEMA + SEED
--------------------------------------------------------- */
async function ensureSchema() {
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(200) NOT NULL,
        email VARCHAR(200) NOT NULL UNIQUE,
        password VARCHAR(255) NOT NULL,
        role VARCHAR(40) DEFAULT 'student',
        is_admin TINYINT(1) DEFAULT 0,
        penalties INT DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      ) ENGINE=InnoDB;
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS resources (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(200) NOT NULL,
        type VARCHAR(100) DEFAULT 'Resource',
        capacity INT DEFAULT 0
      ) ENGINE=InnoDB;
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS bookings (
        id INT AUTO_INCREMENT PRIMARY KEY,
        resource_id INT NOT NULL,
        requester VARCHAR(200) NOT NULL,
        requester_id INT DEFAULT NULL,
        date DATE NOT NULL,
        start_time TIME NOT NULL,
        end_time TIME NOT NULL,
        note TEXT,
        status ENUM('pending','approved','rejected') DEFAULT 'pending',
        qr_code LONGTEXT DEFAULT NULL,
        checked_in TINYINT(1) DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (resource_id) REFERENCES resources(id) ON DELETE CASCADE
      ) ENGINE=InnoDB;
    `);

    // Seed resources
    const [r] = await pool.query(`SELECT COUNT(*) AS cnt FROM resources`);
    if (r[0].cnt === 0) {
      await pool.query(`
        INSERT INTO resources (name, type, capacity) VALUES
        ('Seminar Hall A', 'Hall', 150),
        ('Classroom 101', 'Classroom', 40),
        ('Chemistry Lab', 'Lab', 30),
        ('Projector 1', 'Equipment', 0)
      `);
    }

    // Seed admin
    const [ad] = await pool.query(`SELECT id FROM users WHERE email='a@gmail.com'`);
    if (ad.length === 0) {
      const hash = await bcrypt.hash('1234', 10);
      await pool.query(`
        INSERT INTO users (name,email,password,is_admin,role)
        VALUES ('Admin','a@gmail.com',?,1,'admin')
      `, [hash]);
    }

  } catch (e) {
    console.error("Schema error", e);
    process.exit(1);
  }
}

/* --------------------------------------------------------
      JWT HELPERS
--------------------------------------------------------- */
function signToken(u) {
  return jwt.sign(
    { id: u.id, email: u.email, is_admin: !!u.is_admin, role: u.role },
    JWT_SECRET,
    { expiresIn: "8h" }
  );
}

function authMiddleware(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return err(res, 401, "Unauthorized");

  const token = header.split(" ")[1];
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (e) {
    return err(res, 401, "Invalid token");
  }
}

function adminMiddleware(req, res, next) {
  authMiddleware(req, res, () => {
    if (!req.user.is_admin) return err(res, 403, "Forbidden");
    next();
  });
}

/* --------------------------------------------------------
      AUTH ROUTES
--------------------------------------------------------- */
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password, role } = req.body;

    if (!name || !email || !password)
      return err(res, 400, "Missing fields");

    const [exists] = await pool.query(`SELECT id FROM users WHERE email=?`, [email]);
    if (exists.length) return err(res, 409, "Email already used");

    const hash = await bcrypt.hash(password, 10);

    await pool.query(
      `INSERT INTO users (name,email,password,role) VALUES (?,?,?,?)`,
      [name, email, hash, role || "student"]
    );

    const [[user]] = await pool.query(
      `SELECT id,name,email,role,is_admin,penalties FROM users WHERE email=?`,
      [email]
    );

    const token = signToken(user);

    return ok(res, { token, user });

  } catch (e) {
    console.error("Register error", e);
    return err(res);
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    const [[user]] = await pool.query(`SELECT * FROM users WHERE email=?`, [email]);

    if (!user) return err(res, 401, "Invalid credentials");

    const match = await bcrypt.compare(password, user.password);
    if (!match) return err(res, 401, "Invalid credentials");

    return ok(res, {
      token: signToken(user),
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
        is_admin: !!user.is_admin,
        penalties: user.penalties
      }
    });

  } catch (e) {
    console.error("Login error", e);
    return err(res);
  }
});

/* --------------------------------------------------------
      RESOURCES
--------------------------------------------------------- */
app.get('/api/resources', async (req, res) => {
  const [rows] = await pool.query(`SELECT * FROM resources ORDER BY id`);
  return ok(res, { resources: rows });
});

/* --------------------------------------------------------
      BOOKINGS
--------------------------------------------------------- */
app.get('/api/my-bookings', authMiddleware, async (req, res) => {
  try {
    const userId = req.user.id;

    const [rows] = await pool.query(
      `SELECT b.*, r.name AS resource_name
       FROM bookings b
       JOIN resources r ON b.resource_id = r.id
       WHERE b.requester_id = ?
       ORDER BY b.date DESC, b.start_time DESC`,
      [userId]
    );

    return ok(res, { bookings: rows });

  } catch (e) {
    console.error("MY BOOKINGS ERROR:", e);
    return err(res);
  }
});

// create booking
app.post('/api/bookings', authMiddleware, async (req, res) => {
  try {
    const { resource_id, date, start_time, end_time, note } = req.body;

    if (!resource_id || !date || !start_time || !end_time)
      return err(res, 400, "Missing fields");

    // conflict check
    const [conflict] = await pool.query(
      `SELECT 1 FROM bookings
       WHERE resource_id=? AND date=? AND status='approved'
       AND NOT (end_time <= ? OR start_time >= ?) LIMIT 1`,
      [resource_id, date, start_time, end_time]
    );

    if (conflict.length) return err(res, 409, "Overlapping booking");

    const [[u]] = await pool.query(
      `SELECT name, role FROM users WHERE id=?`,
      [req.user.id]
    );

    const requester = u?.name || "Unknown";
    const role = u?.role || "student";

    const initialStatus = role === "faculty" ? "approved" : "pending";

    const [ins] = await pool.query(
      `INSERT INTO bookings (resource_id, requester, requester_id, date, start_time, end_time, note, status)
       VALUES (?,?,?,?,?,?,?,?)`,
      [resource_id, requester, req.user.id, date, start_time, end_time, note, initialStatus]
    );

    // auto-generate QR
    if (initialStatus === "approved") {
      const qr = await QRCode.toDataURL(`BOOKING:${ins.insertId}`);
      await pool.query(`UPDATE bookings SET qr_code=? WHERE id=?`, [qr, ins.insertId]);
    }

    const [[row]] = await pool.query(`
      SELECT b.*, r.name AS resource_name
      FROM bookings b JOIN resources r ON b.resource_id=r.id
      WHERE b.id=?`, [ins.insertId]);

    return ok(res, { booking: row });

  } catch (e) {
    console.error(e);
    return err(res);
  }
});

// approve/reject (admin)
app.patch('/api/bookings/:id/status', adminMiddleware, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const { status } = req.body;

    if (!["approved","rejected","pending"].includes(status))
      return err(res, 400, "Invalid status");

    await pool.query(
      `UPDATE bookings SET status=? WHERE id=?`,
      [status, id]
    );

    // generate QR on approval
    if (status === "approved") {
      const qr = await QRCode.toDataURL(`BOOKING:${id}`);
      await pool.query(`UPDATE bookings SET qr_code=? WHERE id=?`, [qr, id]);
    }

    const [[updated]] = await pool.query(`
      SELECT b.*, r.name AS resource_name
      FROM bookings b JOIN resources r ON b.resource_id=r.id
      WHERE b.id=?`, [id]);

    return ok(res, { booking: updated });

  } catch (e) {
    return err(res);
  }
});

/* --------------------------------------------------------
      ANALYTICS  (WITH DUMMY DATA)
--------------------------------------------------------- */
app.get('/api/analytics', adminMiddleware, async (req, res) => {
  try {

    const [topResources] = await pool.query(`
      SELECT r.name, COUNT(b.id) AS total
      FROM bookings b
      JOIN resources r ON b.resource_id=r.id
      WHERE b.status='approved'
      GROUP BY r.id
      ORDER BY total DESC
    `);

    const [peakHours] = await pool.query(`
      SELECT HOUR(start_time) AS hour, COUNT(*) AS total
      FROM bookings
      WHERE status='approved'
      GROUP BY hour
      ORDER BY hour
    `);

    const [penalties] = await pool.query(`
      SELECT id,name,email,penalties
      FROM users
      WHERE penalties > 0
      ORDER BY penalties DESC
    `);

    /* ---------- dummy data fallback ---------- */
    const dummyResources = [
      { name: "Seminar Hall A", total: 5 },
      { name: "Classroom 101", total: 3 },
      { name: "Chemistry Lab", total: 2 },
      { name: "Projector 1", total: 1 },
    ];

    const dummyHours = [
      { hour: 8, total: 2 },
      { hour: 10, total: 4 },
      { hour: 12, total: 3 },
      { hour: 14, total: 5 },
      { hour: 16, total: 1 },
    ];

    return ok(res, {
      topResources: topResources.length ? topResources : dummyResources,
      peakHours: peakHours.length ? peakHours : dummyHours,
      penalties
    });

  } catch (e) {
    console.error("Analytics error", e);
    return err(res);
  }
});

/* --------------------------------------------------------
      CRON JOB — NO-SHOW PENALTIES
--------------------------------------------------------- */
cron.schedule("*/10 * * * *", async () => {
  try {
    const [rows] = await pool.query(`
      SELECT id, requester_id
      FROM bookings
      WHERE status='approved' AND checked_in=0
      AND CONCAT(date,' ',end_time) < NOW()
    `);

    for (let b of rows) {
      await pool.query(
        `UPDATE users SET penalties = penalties + 1 WHERE id=?`,
        [b.requester_id]
      );
      console.log("Penalty added → User:", b.requester_id);
    }
  } catch (e) {
    console.error("Cron error", e);
  }
});

/* --------------------------------------------------------
      SPA FALLBACK
--------------------------------------------------------- */
app.get('*', (req, res) => {
  if (req.path.startsWith('/api'))
    return res.status(404).json({ error: 'Not found' });

  return res.sendFile(path.join(__dirname, "public", "index.html"));
});

/* --------------------------------------------------------
      START SERVER
--------------------------------------------------------- */
ensureSchema().then(() => {
  app.listen(PORT, () =>
    console.log(`🚀 Server running → http://localhost:${PORT}`)
  );
});
