
const { neon } = require("@neondatabase/serverless");
const crypto = require("crypto");

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      ok: false,
      success: false,
      error: "Method not allowed."
    });
  }

  try {
    if (!process.env.DATABASE_URL) {
      throw new Error("DATABASE_URL is missing.");
    }

    const sql = neon(process.env.DATABASE_URL);
    const b = req.body || {};

    const pin = String(b.pin || "").trim().toUpperCase();
    const action = String(b.action || "").trim();

    const fail = (message, status = 400) =>
      res.status(status).json({
        ok: false,
        success: false,
        error: message,
        message
      });

    if (!pin) return fail("Enter your registration PIN.");

    if (action === "verify") {
      const rows = await sql`
        SELECT status
        FROM challenge_pins
        WHERE pin = ${pin}
        LIMIT 1
      `;

      if (!rows.length || rows[0].status !== "Unused") {
        return fail("Invalid or already used PIN.");
      }

      return res.status(200).json({
        ok: true,
        success: true
      });
    }

    if (action === "submit") {
      const school = String(b.school || b.school_name || "").trim();
      const student = String(b.student_name || b.student || "").trim();
      const phone = String(b.phone || "").trim();
      const category = String(b.category || "").trim();

      const categories = [
        "Primary",
        "Junior Secondary",
        "Senior Secondary"
      ];

      const phoneDigits = phone.replace(/\D/g, "");

      if (!school || !student || !phone || !categories.includes(category)) {
        return fail("Complete all registration details.");
      }

      if (phone.length > 25 || phoneDigits.length < 7 ||
          phoneDigits.length > 15) {
        return fail("Enter a valid phone number.");
      }

      const code = "QH-" +
        crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase();

      const formNumber = "QH-2027-" +
        crypto.randomUUID().replace(/-/g, "").slice(0, 8).toUpperCase();

      const result = await sql`
        WITH claimed AS (
          UPDATE challenge_pins
          SET status = 'Used',
              used_at = NOW(),
              phone = ${phone}
          WHERE pin = ${pin}
            AND status = 'Unused'
          RETURNING id, pin
        ),
        inserted AS (
          INSERT INTO challenge_registrations (
            registration_code,
            form_number,
            school_name,
            student_name,
            category,
            phone,
            pin,
            amount,
            payment_status
          )
          SELECT
            ${code},
            ${formNumber},
            ${school},
            ${student},
            ${category},
            ${phone},
            ${pin},
            2000,
            'approved'
          FROM claimed
          RETURNING id, registration_code
        ),
        linked AS (
          UPDATE challenge_pins
          SET registration_id = inserted.id
          FROM inserted
          WHERE challenge_pins.pin = ${pin}
          RETURNING challenge_pins.id
        )
        SELECT registration_code FROM inserted
      `;

      if (!result.length) {
        return fail("Invalid or already used PIN.");
      }

      return res.status(200).json({
        ok: true,
        success: true,
        registration_code: code,
        form_number: formNumber,
        message: "Registration successful."
      });
    }

    return fail("Unknown action.");

  } catch (error) {
    console.error("Registration error:", error);

    return res.status(500).json({
      ok: false,
      success: false,
      error: "Registration could not be processed.",
      message: "Registration could not be processed."
    });
  }
};
