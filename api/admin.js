
const { neon } = require("@neondatabase/serverless");
const crypto = require("crypto");

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

function verifyPassword(password, stored) {
  const [salt, hash] = String(stored).split(":");
  if (!salt || !hash) return false;

  const actual = Buffer.from(hashPassword(password, salt), "hex");
  const expected = Buffer.from(hash, "hex");

  return actual.length === expected.length &&
    crypto.timingSafeEqual(actual, expected);
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, error: "Method not allowed." });
  }

  try {
    const sql = neon(process.env.DATABASE_URL);
    const b = req.body || {};
    const action = String(b.action || "");
    const username = String(b.username || "").trim();
    const password = String(b.password || "");

    if (action === "check") {
      const rows = await sql`
        SELECT id FROM challenge_admins LIMIT 1
      `;
      return res.status(200).json({ exists: rows.length > 0 });
    }

    if (action === "create") {
      if (!username || !password) {
        return res.status(400).json({
          ok: false,
          error: "Enter a username and password."
        });
      }

      if (password.length < 8) {
        return res.status(400).json({
          ok: false,
          error: "Password must contain at least 8 characters."
        });
      }

      const salt = crypto.randomBytes(16).toString("hex");
      const passwordHash = salt + ":" + hashPassword(password, salt);

      const created = await sql`
        INSERT INTO challenge_admins (username, password_hash)
        SELECT ${username}, ${passwordHash}
        WHERE NOT EXISTS (
          SELECT 1 FROM challenge_admins
        )
        RETURNING id
      `;

      if (!created.length) {
        return res.status(400).json({
          ok: false,
          error: "Admin already exists."
        });
      }

      return res.status(200).json({ ok: true });
    }

    const admins = await sql`
      SELECT username, password_hash
      FROM challenge_admins
      WHERE username = ${username}
      LIMIT 1
    `;

    if (!admins.length ||
        !verifyPassword(password, admins[0].password_hash)) {
      return res.status(401).json({
        ok: false,
        error: "Wrong login or unauthorized."
      });
    }

    if (action === "login") {
      return res.status(200).json({
        ok: true,
        username: admins[0].username
      });
    }

    if (action === "genpin") {
      let pin = "";
      let created = false;

      for (let i = 0; i < 5 && !created; i++) {
        pin = "QH-" + crypto.randomInt(100000, 1000000);

        const result = await sql`
          INSERT INTO challenge_pins (pin, status)
          VALUES (${pin}, 'Unused')
          ON CONFLICT (pin) DO NOTHING
          RETURNING id
        `;

        created = result.length > 0;
      }

      if (!created) {
        throw new Error("Could not generate a unique PIN.");
      }

      return res.status(200).json({ ok: true, pin });
    }

    if (action === "list") {
      const pins = await sql`
        SELECT id, pin, phone, status, created_at
        FROM challenge_pins
        ORDER BY id DESC
      `;

      const regs = await sql`
        SELECT
          id,
          form_number,
          student_name,
          school_name AS school,
          category,
          phone,
          pin,
          tx_id,
          status,
          payment_status,
          registration_code,
          created_at
        FROM challenge_registrations
        ORDER BY id DESC
      `;

      return res.status(200).json({
        ok: true,
        pins,
        regs
      });
    }

    return res.status(400).json({
      ok: false,
      error: "Unknown action."
    });

  } catch (error) {
    console.error("Admin API error:", error);

    return res.status(500).json({
      ok: false,
      error: "Admin request could not be completed."
    });
  }
};
