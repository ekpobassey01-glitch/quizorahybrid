
export async function onRequestPost({ request, env }) {
  try {
    const data = await request.json();

    const school = String(data.school_name || "").trim();
    const student = String(data.student_name || "").trim();
    const category = String(data.category || "").trim();

    if (!school || !student || !category) {
      return Response.json({
        success: false,
        message: "Please complete all registration fields."
      }, { status: 400 });
    }

    const code = "QHC-" + crypto.randomUUID().toUpperCase();

    await env.CHALLENGE_DB.prepare(`
      INSERT INTO challenge_registrations
      (registration_code, school_name, student_name,
       category, amount, payment_status)
      VALUES (?, ?, ?, ?, ?, ?)
    `).bind(
      code,
      school,
      student,
      category,
      2000,
      "pending"
    ).run();

    return Response.json({
      success: true,
      registration_code: code,
      message: "Registration successful."
    });

  } catch (error) {
    return Response.json({
      success: false,
      message: "Registration could not be completed."
    }, { status: 500 });
  }
}
