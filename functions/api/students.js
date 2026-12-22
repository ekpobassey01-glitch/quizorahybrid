
export async function onRequestPost({ request, env }) {
  const b = await request.json();
  const r = await env.DB.prepare(`SELECT * FROM hybrid_registrations WHERE phone=? AND password=?`).first(b.phone,b.password);
  if(!r) return Response.json({error:'Login failed'});
  return Response.json({ok:true, student:r});
}
export async function onRequestGet({ env }) {
  const {results} = await env.DB.prepare(`SELECT student_name,school,category FROM hybrid_registrations WHERE status='Approved' ORDER BY id DESC`).all();
  return Response.json({ok:true, approved:results});
}
