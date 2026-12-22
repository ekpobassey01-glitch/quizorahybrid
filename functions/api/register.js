export async function onRequestPost({ request, env }) {
  const b = await request.json();
  // STEP A: VERIFY PIN - unlock form
  if(b.action==='verify'){
    const p = await env.DB.prepare(`SELECT * FROM hybrid_pins WHERE pin=?`).first(b.pin);
    if(!p) return Response.json({error:'Invalid PIN'});
    if(p.status!=='Unused') return Response.json({error:'This PIN has already been used'});
    return Response.json({ok:true});
  }
  // STEP B: SUBMIT FORM
  if(b.action==='submit'){
    const p = await env.DB.prepare(`SELECT * FROM hybrid_pins WHERE pin=?`).first(b.pin);
    if(!p || p.status!=='Unused') return Response.json({error:'PIN invalid or already used'});
    // Auto Form Number
    const c = await env.DB.prepare(`SELECT COUNT(*) as n FROM hybrid_registrations`).first();
    const form_number = 'QH-' + String((c.n||0)+1).padStart(3,'0');
    await env.DB.prepare(`INSERT INTO hybrid_registrations (school,student_name,category,phone,password,tx_id,pin,form_number,status,created_at) VALUES (?,?,?,?,?,?,'Approved',?)`)
      .bind(b.school,b.student_name,b.category,b.phone,b.password,b.tx_id||'',b.pin,form_number,new Date().toISOString()).run();
    await env.DB.prepare(`UPDATE hybrid_pins SET status='Used', phone=? WHERE pin=?`).bind(b.phone,b.pin).run();
    return Response.json({ok:true, form_number});
  }
  return Response.json({error:'Unknown'});
}
