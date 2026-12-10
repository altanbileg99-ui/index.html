
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
require("dotenv").config();

const app = express();
const db = new Database("kenzo.db");

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(session({
  secret: process.env.SESSION_SECRET || "temporary-dev-secret",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production"
  }
}));

app.use(express.static(__dirname));

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS listings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT,
    price INTEGER NOT NULL,
    seller_id INTEGER NOT NULL
  );
`);

function requireLogin(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({ error: "Нэвтэрнэ үү" });
  }
  next();
}

app.post("/api/register", async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password || password.length < 8) {
      return res.status(400).json({
        error: "Нэр болон 8-аас дээш тэмдэгттэй нууц үг шаардлагатай"
      });
    }

    const hash = await bcrypt.hash(password, 12);

    const result = db.prepare(
      "INSERT INTO users (username, password) VALUES (?, ?)"
    ).run(username.trim(), hash);

    req.session.userId = result.lastInsertRowid;

    res.json({ ok: true, username: username.trim() });
  } catch {
    res.status(400).json({ error: "Нэр давхардсан байна" });
  }
});

app.post("/api/login", async (req, res) => {
  const { username, password } = req.body;

  const user = db.prepare(
    "SELECT * FROM users WHERE username = ?"
  ).get(username || "");

  if (!user || !(await bcrypt.compare(password || "", user.password))) {
    return res.status(401).json({ error: "Нэвтрэх мэдээлэл буруу" });
  }

  req.session.userId = user.id;
  res.json({ ok: true, username: user.username });
});

app.post("/api/logout", (req, res) => {
  req.session.destroy(() => {
    res.json({ ok: true });
  });
});

app.get("/api/listings", (req, res) => {
  const listings = db.prepare(`
    SELECT listings.id, listings.title, listings.description,
    listings.price, users.username AS seller
    FROM listings
    JOIN users ON users.id = listings.seller_id
    ORDER BY listings.id DESC
  `).all();

  res.json(listings);
});

app.post("/api/listings", requireLogin, (req, res) => {
  const { title, description, price } = req.body;
  const amount = Number(price);

  if (!title || !Number.isSafeInteger(amount) || amount < 0) {
    return res.status(400).json({ error: "Мэдээллээ шалгана уу" });
  }

  const result = db.prepare(`
    INSERT INTO listings (title, description, price, seller_id)
    VALUES (?, ?, ?, ?)
  `).run(
    title.trim(),
    description || "",
    amount,
    req.session.userId
  );

  res.json({ ok: true, id: result.lastInsertRowid });
});

app.get("/api/me", (req, res) => {
  if (!req.session.userId) {
    return res.json({ loggedIn: false });
  }

  const user = db.prepare(
    "SELECT id, username FROM users WHERE id = ?"
  ).get(req.session.userId);

  res.json({ loggedIn: true, user });
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log("KENZO GAME STORE server: " + PORT);
});
