
export async function onRequestPost({ request, env }) {
  const b = await request.json();
  if(b.action==='create'){
    const ex = await env.DB.prepare(`SELECT * FROM hybrid_admin WHERE id=1`).first();
    if(ex) return Response.json({error:'Admin exists'});
    await env.DB.prepare(`INSERT INTO hybrid_admin (id,username,password) VALUES (1,?,?)`).bind(b.username,b.password).run();
    return Response.json({ok:true});
  }
  if(b.action==='login'){
    const a = await env.DB.prepare(`SELECT * FROM hybrid_admin WHERE username=? AND password=?`).first(b.username,b.password);
    if(!a) return Response.json({error:'Wrong login'});
    return Response.json({ok:true, username:a.username});
  }
  if(b.action==='check'){
    const a = await env.DB.prepare(`SELECT * FROM hybrid_admin WHERE id=1`).first();
    return Response.json({exists:!!a});
  }
  // AUTH CHECK for below
  const a = await env.DB.prepare(`SELECT * FROM hybrid_admin WHERE username=? AND password=?`).first(b.username,b.password);
  if(!a) return Response.json({error:'Unauthorized'});
  if(b.action==='genpin'){
    let pin=''; let ok=false;
    for(let i=0;i<5 && !ok;i++){
      pin='QH-'+Math.floor(100000+Math.random()*900000);
      try{ await env.DB.prepare(`INSERT INTO hybrid_pins (pin,status,created_at) VALUES (?,'Unused',?)`).bind(pin,new Date().toISOString()).run(); ok=true; }catch(e){}
    }
    return Response.json({ok:true, pin});
  }
  if(b.action==='list'){
    const pins = await env.DB.prepare(`SELECT * FROM hybrid_pins ORDER BY id DESC`).all();
    const regs = await env.DB.prepare(`SELECT * FROM hybrid_registrations ORDER BY id DESC`).all();
    return Response.json({ok:true, pins:pins.results, regs:regs.results});
  }
  return Response.json({error:'Unknown'});
}
