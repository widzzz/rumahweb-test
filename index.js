const express = require("express");
const db = require("./db");
const argon2 = require("argon2");
const jwt = require("jsonwebtoken");

const authenticateToken = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).json({
      message: "Access denied. No token provided."
    });
  }

  jwt.verify(token, process.env.JWT_SECRET || "your_fallback_secret", (err, decodedUser) => {
    if (err) {
      return res.status(403).json({
        message: "Invalid or expired token."
      });
    }

    req.user = decodedUser;

    next();
  });
};

const app = express();

app.use(express.json());

app.post("/users", async (req, res) => {
  // I am unsure because the rumahweb test requirements say everything should be with JWT except the login
  // I assume that maybe we return the JWT for register because the tutorial don't say explicitly about admin user that can create new user
  try {
    const { username, name, password } = req.body;

    if (!username || !name || !password) {
      return res.status(400).json({ message: "Username, name, and password are required." });
    }

    const [existing] = await db.query("SELECT id FROM users WHERE username = ?", [username]);
    if (existing.length > 0) {
      return res.status(400).json({ message: "User already exists." });
    }

    const hashedPassword = await argon2.hash(password);

    const [result] = await db.query(
      "INSERT INTO users (username, name, password) VALUES (?, ?, ?)",
      [username, name, hashedPassword]
    );

    const token = jwt.sign(
      { id: result.insertId, username },
      process.env.JWT_SECRET || "your_fallback_secret",
      { expiresIn: "24h" }
    );

    return res.status(201).json({
      message: "User registered successfully.",
      user: {
        id: result.insertId,
        username,
        name
      },
      token
    });

  } catch (error) {
    console.error("Registration error:", error);
    return res.status(500).json({ message: "Internal server error." });
  }
});

app.post("/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({
        message: "Username and password are required."
      });
    }

    const [users] = await db.query(
      "SELECT id, username, name, password FROM users WHERE username = ?",
      [username]
    );

    if (users.length === 0) {
      return res.status(401).json({
        message: "Invalid username or password."
      });
    }

    const user = users[0];

    const isPasswordValid = await argon2.verify(user.password, password);

    if (!isPasswordValid) {
      return res.status(401).json({
        message: "Invalid username or password."
      });
    }

    const token = jwt.sign(
      { id: user.id, username: user.username },
      process.env.JWT_SECRET || "your_fallback_secret",
      { expiresIn: "24h" }
    );

    return res.status(200).json({
      message: "Login successful.",
      user: {
        id: user.id,
        username: user.username,
        name: user.name
      },
      token
    });

  } catch (error) {
    console.error("Login error:", error);
    return res.status(500).json({
      message: "Internal server error."
    });
  }
});

app.get("/users", authenticateToken, async (req, res) => {
  try {
    const [users] = await db.query("SELECT id, username, name FROM users");

    return res.status(200).json({
      message: "Users retrieved successfully.",
      users: users
    });

  } catch (error) {
    console.error("Error fetching users:", error);
    return res.status(500).json({
      message: "Internal server error."
    });
  }
});

app.get("/users/:id", authenticateToken, async (req, res) => {
  try {
    const userId = req.params.id;

    const [users] = await db.query(
      "SELECT id, username, name FROM users WHERE id = ?",
      [userId]
    );

    if (users.length === 0) {
      return res.status(404).json({
        message: "User not found."
      });
    }

    return res.status(200).json({
      message: "User details retrieved successfully.",
      user: users[0]
    });

  } catch (error) {
    console.error("Error fetching user details:", error);
    return res.status(500).json({
      message: "Internal server error."
    });
  }
});

app.delete("/users/:id", authenticateToken, async (req, res) => {
  // I assume it should be soft delete not hard delete
  // Also because it has no explicit admin role requirements, so I limit that user could only delete their own account
  try {
    const userId = req.params.id;

    if (req.user.id !== parseInt(userId)) {
      return res.status(403).json({
        message: "Forbidden. You can only delete your own account."
      });
    }


    const [result] = await db.query(
      "UPDATE users SET deleted_at = NOW() WHERE id = ? AND deleted_at IS NULL",
      [userId]
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({
        message: "User not found or already deleted."
      });
    }

    return res.status(200).json({
      message: "User account successfully deactivated."
    });

  } catch (error) {
    console.error("Error soft deleting user:", error);
    return res.status(500).json({
      message: "Internal server error."
    });
  }
});

app.put("/users/:id", authenticateToken, async (req, res) => {
  // Limits updates to the user's own account (no admin roles) and ensures it isn't soft-deleted.
  // Dynamically builds the query using parallel `fields` and `values` arrays to allow partial updates
  // without overwriting omitted data. `userId` is pushed last to match the final `WHERE id = ?` placeholder.
  try {
    const userId = req.params.id;
    const { username, name, password } = req.body;

    if (req.user.id !== parseInt(userId)) {
      return res.status(403).json({
        message: "Forbidden. You can only update your own account."
      });
    }

    const fields = [];
    const values = [];

    if (username) {
      fields.push("username = ?");
      values.push(username);
    }

    if (name) {
      fields.push("name = ?");
      values.push(name);
    }

    if (password) {
      const hashedPassword = await argon2.hash(password);
      fields.push("password = ?");
      values.push(hashedPassword);
    }

    if (fields.length === 0) {
      return res.status(400).json({
        message: "At least one field (username, name, or password) must be provided to update."
      });
    }

    values.push(userId);

    const [result] = await db.query(
      `UPDATE users SET ${fields.join(", ")} WHERE id = ? AND deleted_at IS NULL`,
      values
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({
        message: "User not found or account is deactivated."
      });
    }

    return res.status(200).json({
      message: "User profile updated successfully."
    });

  } catch (error) {
    if (error.code === "ER_DUP_ENTRY") {
      return res.status(400).json({
        message: "Username is already taken."
      });
    }

    console.error("Error updating user:", error);
    return res.status(500).json({
      message: "Internal server error."
    });
  }
});

app.listen(3000, () => {
  console.log("Server running on http://localhost:3000");
});
