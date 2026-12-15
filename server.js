require("dotenv").config();

const express = require("express");
const session = require("express-session");
const path = require("path");
const fs = require("fs");
const initSqlJs = require("sql.js");
const bcrypt = require("bcryptjs");

const app = express();
app.set("trust proxy", 1);
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: true }));

app.use(session({
  secret: process.env.SESSION_SECRET || "cg-animal-support-local-secret-change-this",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: false,
    maxAge: 24 * 60 * 60 * 1000
  }
}));

app.use(express.static(path.join(__dirname, "public")));

let db;
const dataFolder = path.join(__dirname, "data");
const dbPath = path.join(dataFolder, "complaints.sqlite");

function saveDatabase() {
  if (!fs.existsSync(dataFolder)) {
    fs.mkdirSync(dataFolder, { recursive: true });
  }

  fs.writeFileSync(dbPath, Buffer.from(db.export()));
}

function run(sql, values = []) {
  db.run(sql, values);
  saveDatabase();
}

function query(sql, values = []) {
  const statement = db.prepare(sql);
  statement.bind(values);

  const rows = [];

  while (statement.step()) {
    rows.push(statement.getAsObject());
  }

  statement.free();
  return rows;
}

function clean(value) {
  return String(value || "").trim();
}

function getUser(req) {
  if (!req.session.userId || req.session.isAdmin) return null;

  return query(
    `SELECT id, full_name, username, email, phone, created_at
     FROM users WHERE id = ?`,
    [req.session.userId]
  )[0] || null;
}

function requireLogin(req, res, next) {
  if (!req.session.userId || req.session.isAdmin) {
    return res.status(401).json({
      message: "Please login first."
    });
  }

  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.isAdmin) {
    return res.status(401).json({
      message: "Admin login required."
    });
  }

  next();
}

function logActivity(userId, activity) {
  run(
    `INSERT INTO activities (user_id, activity, created_at)
     VALUES (?, ?, ?)`,
    [userId, activity, new Date().toISOString()]
  );
}

function destroySession(req, res) {
  req.session.destroy(() => {
    res.clearCookie("connect.sid");
    res.json({ success: true, message: "Logged out." });
  });
}

async function startServer() {
  const SQL = await initSqlJs();

  if (!fs.existsSync(dataFolder)) {
    fs.mkdirSync(dataFolder, { recursive: true });
  }

  if (fs.existsSync(dbPath)) {
    db = new SQL.Database(fs.readFileSync(dbPath));
  } else {
    db = new SQL.Database();
  }

  // Main database tables.
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      full_name TEXT NOT NULL,
      username TEXT NOT NULL UNIQUE,
      email TEXT NOT NULL UNIQUE,
      phone TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS activities (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      activity TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS complaints (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      name TEXT,
      phone TEXT,
      district TEXT,
      location TEXT,
      issue TEXT,
      description TEXT,
      status TEXT DEFAULT 'Pending',
      created_at TEXT
    );
  `);

  // Keep existing database records intact.
  saveDatabase();

  // HOME PAGE
  app.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, "public", "index.html"));
  });

  // USER REGISTRATION
  app.post("/api/register", async (req, res) => {
    try {
      const fullName = clean(req.body.fullName || req.body.full_name);
      const username = clean(req.body.username).toLowerCase();
      const email = clean(req.body.email).toLowerCase();
      const phone = clean(req.body.phone);
      const password = String(req.body.password || "");

      if (!fullName || !username || !email || !phone || !password) {
        return res.status(400).json({
          message: "All fields are required."
        });
      }

      if (fullName.length > 80) {
        return res.status(400).json({
          message: "Name is too long."
        });
      }

      if (!/^[a-z0-9_]{4,30}$/.test(username)) {
        return res.status(400).json({
          message: "Username must be 4-30 characters (letters, numbers, underscore)."
        });
      }

      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 120) {
        return res.status(400).json({
          message: "Enter a valid email address."
        });
      }

      if (!/^[+]?[0-9 -]{10,15}$/.test(phone)) {
        return res.status(400).json({
          message: "Enter a valid mobile number."
        });
      }

      if (
        Buffer.byteLength(password, "utf8") < 8 ||
        Buffer.byteLength(password, "utf8") > 72
      ) {
        return res.status(400).json({
          message: "Password must be 8-72 bytes."
        });
      }

      const existing = query(
        "SELECT id FROM users WHERE username = ? OR email = ?",
        [username, email]
      );

      if (existing.length) {
        return res.status(409).json({
          message: "Username or email already registered."
        });
      }

      const passwordHash = await bcrypt.hash(password, 12);

      run(
        `INSERT INTO users
        (full_name, username, email, phone, password_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?)`,
        [
          fullName,
          username,
          email,
          phone,
          passwordHash,
          new Date().toISOString()
        ]
      );

      res.status(201).json({
        success: true,
        message: "Account created successfully. Please login now."
      });

    } catch (error) {
      console.error("Registration error:", error);
      res.status(500).json({
        message: "Account creation failed."
      });
    }
  });

  // USER LOGIN
  app.post("/api/login", async (req, res) => {
    try {
      const username = clean(
        req.body.username ||
        req.body.email ||
        req.body.loginUsername
      ).toLowerCase();

      const password = String(
        req.body.password ||
        req.body.loginPassword ||
        ""
      );

      if (!username || !password) {
        return res.status(400).json({
          message: "Enter username and password."
        });
      }

      const user = query(
        `SELECT * FROM users
         WHERE lower(username) = ? OR lower(email) = ?`,
        [username, username]
      )[0];

      if (!user) {
        return res.status(401).json({
          message: "Invalid username or password."
        });
      }

      const passwordMatches = await bcrypt.compare(
        password,
        user.password_hash
      );

      if (!passwordMatches) {
        return res.status(401).json({
          message: "Invalid username or password."
        });
      }

      req.session.regenerate((error) => {
        if (error) {
          return res.status(500).json({
            message: "Login session could not be created."
          });
        }

        req.session.userId = user.id;
        req.session.isAdmin = false;

        req.session.save((saveError) => {
          if (saveError) {
            return res.status(500).json({
              message: "Session error."
            });
          }

          logActivity(user.id, "User logged in");

          res.json({
            success: true,
            message: "Login successful."
          });
        });
      });

    } catch (error) {
      console.error("Login error:", error);
      res.status(500).json({
        message: "Login failed."
      });
    }
  });

  // CURRENT USER PROFILE
  app.get("/api/me", requireLogin, (req, res) => {
    const user = getUser(req);

    if (!user) {
      return res.status(401).json({
        message: "User not found."
      });
    }

    res.json({ user });
  });

  // USER ACTIVITY HISTORY
  app.get("/api/my/activities", requireLogin, (req, res) => {
    const activities = query(
      `SELECT activity, created_at
       FROM activities
       WHERE user_id = ?
       ORDER BY id DESC`,
      [req.session.userId]
    );

    res.json({ activities });
  });

  // RECORD GOVERNMENT PORTAL VISITS
  app.post("/api/activity", requireLogin, (req, res) => {
    const allowed = [
      "NIDAAN",
      "AHD Department",
      "CM Helpline",
      "Gauseva Aayog"
    ];

    // Accept both action and activity field names.
    const activity = clean(req.body.activity || req.body.action);

    if (!allowed.includes(activity)) {
      return res.status(400).json({
        message: "Invalid activity."
      });
    }

    logActivity(
      req.session.userId,
      "Opened " + activity
    );

    res.json({ success: true });
  });

  // USER LOGOUT
  app.post("/api/logout", (req, res) => {
    destroySession(req, res);
  });

  // ADMIN LOGIN
  app.post("/api/admin/login", (req, res) => {
    const username = clean(req.body.username);
    const password = String(req.body.password || "");

    const adminUsername = process.env.ADMIN_USERNAME || "admin";
    const adminPassword =
      process.env.ADMIN_PASSWORD || "ChangeThisPassword123!";

    if (
      username !== adminUsername ||
      password !== adminPassword
    ) {
      return res.status(401).json({
        message: "Invalid admin credentials."
      });
    }

    req.session.regenerate((error) => {
      if (error) {
        return res.status(500).json({
          message: "Admin login failed."
        });
      }

      req.session.isAdmin = true;

      req.session.save((saveError) => {
        if (saveError) {
          return res.status(500).json({
            message: "Admin session error."
          });
        }

        res.json({
          success: true,
          message: "Admin login successful."
        });
      });
    });
  });

  // CHECK ADMIN SESSION
  app.get("/api/admin/me", requireAdmin, (req, res) => {
    res.json({
      success: true,
      admin: true
    });
  });

  // ADMIN DASHBOARD STATISTICS
  app.get("/api/admin/stats", requireAdmin, (req, res) => {
    const totalUsers = query(
      "SELECT COUNT(*) AS total FROM users"
    )[0].total;

    const totalActivities = query(
      "SELECT COUNT(*) AS total FROM activities"
    )[0].total;

    const today = new Date().toISOString().slice(0, 10);

    const todayUsers = query(
      "SELECT COUNT(*) AS total FROM users WHERE substr(created_at, 1, 10) = ?",
      [today]
    )[0].total;

    res.json({
      totalUsers,
      totalActivities,
      todayUsers
    });
  });

  // ADMIN REGISTERED USERS LIST
  app.get("/api/admin/users", requireAdmin, (req, res) => {
    const users = query(
      `SELECT id, full_name, username, email, phone, created_at
       FROM users
       ORDER BY id DESC`
    );

    res.json({ users });
  });

  // ADMIN USER ACTIVITY HISTORY
  app.get("/api/admin/activities", requireAdmin, (req, res) => {
    const activities = query(
      `SELECT
        activities.id,
        activities.user_id,
        activities.activity,
        activities.created_at,
        users.full_name,
        users.username
       FROM activities
       LEFT JOIN users ON users.id = activities.user_id
       ORDER BY activities.id DESC
       LIMIT 500`
    );

    res.json({ activities });
  });

  // ADMIN LOGOUT
  app.post("/api/admin/logout", (req, res) => {
    destroySession(req, res);
  });

  app.listen(PORT, () => {
    console.log(
      `CG Animal Support running at http://localhost:${PORT}`
    );
  });
}

startServer().catch(error => {
  console.error("Server startup error:", error);
});
