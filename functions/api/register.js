export async function onRequestPost({ request, env }) {
  try {
    const b = await request.json();

    const pin = String(b.pin || "").trim().toUpperCase();

    if (!pin) {
      return Response.json({
        ok: false,
        error: "Enter your registration PIN."
      }, { status: 400 });
    }

    // Verify the PIN
    if (b.action === "verify") {
      const p = await env.CHALLENGE_DB.prepare(`
        SELECT status
        FROM challenge_pins
        WHERE pin = ?
      `).bind(pin).first();

      if (!p || p.status !== "Unused") {
        return Response.json({
          ok: false,
          error: "Invalid or already used PIN."
        }, { status: 400 });
      }

      return Response.json({ ok: true });
    }

    // Submit registration
    if (b.action === "submit") {
      const school = String(b.school || "").trim();
      const student = String(b.student_name || "").trim();
      const category = String(b.category || "").trim();

      const categories = [
        "Primary",
        "Junior Secondary",
        "Senior Secondary"
      ];

      if (!school || !student ||
          !categories.includes(category)) {
        return Response.json({
          ok: false,
          error: "Complete all registration details."
        }, { status: 400 });
      }

      const code = "QH-" +
        crypto.randomUUID()
          .replace(/-/g, "")
          .slice(0, 12)
          .toUpperCase();

      const results = await env.CHALLENGE_DB.batch([
        env.CHALLENGE_DB.prepare(`
          INSERT INTO challenge_registrations
          (
            registration_code,
            school_name,
            student_name,
            category,
            amount,
            payment_status
          )
          SELECT ?, ?, ?, ?, 2000, 'approved'
          FROM challenge_pins
          WHERE pin = ? AND status = 'Unused'
        `).bind(code, school, student, category, pin),

        env.CHALLENGE_DB.prepare(`
          UPDATE challenge_pins
          SET status = 'Used',
              used_at = CURRENT_TIMESTAMP,
              registration_id = (
                SELECT id
                FROM challenge_registrations
                WHERE registration_code = ?
              )
          WHERE pin = ?
            AND status = 'Unused'
            AND EXISTS (
              SELECT 1
              FROM challenge_registrations
              WHERE registration_code = ?
            )
        `).bind(code, pin, code)
      ]);

      if (results[0].meta.changes !== 1) {
        return Response.json({
          ok: false,
          error: "Invalid or already used PIN."
        }, { status: 400 });
      }

      return Response.json({
        ok: true,
        registration_code: code
      });
    }

    return Response.json({
      ok: false,
      error: "Unknown action."
    }, { status: 400 });

  } catch (error) {
    return Response.json({
      ok: false,
      error: "Registration could not be processed."
    }, { status: 500 });
  }
}
