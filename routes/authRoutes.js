import express from "express";
import { connectToDb } from "../database/db.js";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

const router = express.Router();

// Register
router.post("/registerpage", async (req, res) => {
  const { username, email, password } = req.body;

  try {
    const db = await connectToDb();
    const [rows] = await db.query("SELECT * FROM users WHERE email = ?", [email]);

    if (rows.length > 0) {
      return res.status(409).json({ message: "User already exists" });
    }

    const hashPassword = await bcrypt.hash(password, 10);

    await db.query(
      "INSERT INTO users(username,email,password) VALUES (?,?,?)",
      [username, email, hashPassword]
    );

    return res.status(201).json({ message: "User registered successfully" });
  } catch (err) {
    console.error("🔥 ERROR:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

// Login
router.post("/loginpage", async (req, res) => {
  const { email, password } = req.body;

  try {
    const db = await connectToDb();
    const [rows] = await db.query("SELECT * FROM users WHERE email = ?", [email]);

    if (rows.length === 0) {
      return res.status(404).json({ message: "User not found" });
    }

    const isMatch = await bcrypt.compare(password, rows[0].password);
    if (!isMatch) {
      return res.status(401).json({ message: "Wrong password" });
    }

    const token = jwt.sign({ id: rows[0].id }, process.env.JWT_SECRET, { expiresIn: "8h" });

    return res.status(200).json({ token });
  } catch (err) {
    console.error("🔥 ERROR:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

export default router;
  