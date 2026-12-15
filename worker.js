// deploy 3
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"Content-Type,Authorization","Access-Control-Allow-Methods":"GET,POST,PATCH,OPTIONS"};
const json=(d,s=200)=>new Response(JSON.stringify(d),{status:s,headers:{...cors,"Content-Type":"application/json"}});
const id=()=>crypto.randomUUID();
const now=()=>new Date().toISOString();
async function hash(t){const b=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(t));return [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("")}
async function passHash(p){const s=id();return s+":"+await hash(s+p)}
async function passOk(p,stored){const[s,h]=stored.split(":");return await hash(s+p)===h}
async function auth(req,env){const t=(req.headers.get("Authorization")||"").replace("Bearer ","");if(!t)return null;return await env.DB.prepare("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.status='active'").bind(await hash(t),now()).first()}
async function audit(env,inst,user,action,details=""){await env.DB.prepare("INSERT INTO audit_logs(id,institution_id,user_id,action,details,created_at) VALUES(?,?,?,?,?,?)").bind(id(),inst,user,action,details,now()).run()}

export default{async fetch(req,env){
 if(req.method==="OPTIONS")return new Response(null,{headers:cors});
 const url=new URL(req.url),path=url.pathname;
 let body={}; if(req.method!=="GET"){try{body=await req.json()}catch{}}
 try{
  if(path==="/"||path==="/health")return json({ok:true,service:"QuizoraHybrid API"});

  if(path==="/setup/super-admin"&&req.method==="POST"){
   if(!env.SUPER_ADMIN_SETUP_KEY||body.setupKey!==env.SUPER_ADMIN_SETUP_KEY)return json({error:"Invalid setup key"},403);
   const exists=await env.DB.prepare("SELECT id FROM users WHERE role='super_admin'").first();
   if(exists)return json({error:"Super admin already exists"},409);
   if(!body.fullName||!body.email||!body.password)return json({error:"Full name, email and password required"},400);
   const uid=id();
   await env.DB.prepare("INSERT INTO users(id,institution_id,full_name,email,phone,password_hash,role,status,created_at) VALUES(?,NULL,?,?,?,?, 'super_admin','active',?)").bind(uid,body.fullName,body.email.toLowerCase(),body.phone||null,await passHash(body.password),now()).run();
   await audit(env,null,uid,"super_admin_created",body.email);
   return json({ok:true,message:"Super admin created"});
  }

  if(path==="/auth/login"&&req.method==="POST"){
   const u=await env.DB.prepare("SELECT * FROM users WHERE email=?").bind((body.email||"").toLowerCase()).first();
   if(!u||u.status!=="active"||!await passOk(body.password||"",u.password_hash))return json({error:"Invalid email or password"},401);
   if(u.institution_id){
    const inst=await env.DB.prepare("SELECT status,subscription_expiry FROM institutions WHERE id=?").bind(u.institution_id).first();
    if(!inst||inst.status!=="active")return json({error:"Institution is not active"},403);
    if(inst.subscription_expiry&&inst.subscription_expiry<now())return json({error:"Subscription expired"},403);
   }
   const token=id()+id(),exp=new Date(Date.now()+7*864e5).toISOString();
   await env.DB.prepare("INSERT INTO sessions(id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)").bind(id(),u.id,await hash(token),exp,now()).run();
   return json({ok:true,token,user:{id:u.id,fullName:u.full_name,email:u.email,role:u.role,institutionId:u.institution_id}});
  }

  const user=await auth(req,env);

  if(path==="/auth/me"){
   if(!user)return json({error:"Unauthorized"},401);
   return json({ok:true,user:{id:user.id,fullName:user.full_name,email:user.email,role:user.role,institutionId:user.institution_id}});
  }

  if(path==="/admin/pins"&&req.method==="POST"){
   if(!user||user.role!=="super_admin")return json({error:"Super admin only"},403);
   const pin="QZ-"+Math.random().toString(36).slice(2,6).toUpperCase()+"-"+Math.random().toString(36).slice(2,6).toUpperCase();
   const years=[1,2,3].includes(body.planYears)?body.planYears:1;
   const deadline=new Date(Date.now()+30*864e5).toISOString();
   await env.DB.prepare("INSERT INTO activation_pins(id,pin_hash,institution_id,plan_years,purpose,status,activation_deadline,generated_at) VALUES(?,?,NULL,?,'activation','unused',?,?)").bind(id(),await hash(pin),years,deadline,now()).run();
   await audit(env,null,user.id,"pin_generated",years+" year");
   return json({ok:true,pin,planYears:years,activationDeadline:deadline});
  }

  if(path==="/activate"&&req.method==="POST"){
   const pin=await env.DB.prepare("SELECT * FROM activation_pins WHERE pin_hash=? AND status='unused'").bind(await hash((body.pin||"").trim().toUpperCase())).first();
   if(!pin)return json({error:"Invalid or used PIN"},400);
   if(pin.activation_deadline&&pin.activation_deadline<now())return json({error:"PIN expired"},400);
   if(!body.institutionName||!body.adminName||!body.email||!body.password)return json({error:"Institution and admin details required"},400);
   const instId=id(),adminId=id(),start=now(),expiry=new Date(Date.now()+pin.plan_years*365*864e5).toISOString();
   const studentLimit=[500,1000,1500,2000,3000].includes(body.studentLimit)?body.studentLimit:1000;
   await env.DB.batch([
    env.DB.prepare("INSERT INTO institutions(id,name,type,scope,email,phone,address,status,subscription_start,subscription_expiry,student_limit,created_at) VALUES(?,?,?,'institution',?,?,?,'active',?,?,?,?)").bind(instId,body.institutionName,body.type||"school",body.email.toLowerCase(),body.phone||null,body.address||null,start,expiry,studentLimit,now()),
    env.DB.prepare("INSERT INTO users(id,institution_id,full_name,email,phone,password_hash,role,status,created_at) VALUES(?,?,?,?,?,?,'institution_admin','active',?)").bind(adminId,instId,body.adminName,body.email.toLowerCase(),body.phone||null,await passHash(body.password),now()),
    env.DB.prepare("UPDATE activation_pins SET status='used',institution_id=?,used_at=? WHERE id=?").bind(instId,now(),pin.id)
   ]);
   await audit(env,instId,adminId,"institution_activated",body.institutionName);
   return json({ok:true,message:"Institution activated",institutionId:instId,subscriptionExpiry:expiry,studentLimit});
  }

  if(path==="/admin/overview"&&req.method==="GET"){
   if(!user||user.role!=="super_admin")return json({error:"Super admin only"},403);
   const one=async q=>(await env.DB.prepare(q).first()).c;
   const soon=new Date(Date.now()+30*864e5).toISOString();
   const insts=await env.DB.prepare("SELECT i.*,(SELECT COUNT(*) FROM users u WHERE u.institution_id=i.id AND u.role='student') student_count,(SELECT COUNT(*) FROM users u WHERE u.institution_id=i.id AND u.role='teacher') teacher_count,(SELECT COUNT(*) FROM classes c WHERE c.institution_id=i.id) class_count,(SELECT COUNT(*) FROM exams e WHERE e.institution_id=i.id) exam_count,(SELECT COUNT(*) FROM attempts a WHERE a.institution_id=i.id) attempt_count FROM institutions i ORDER BY i.created_at DESC").all();
   const pins=await env.DB.prepare("SELECT status,COUNT(*) c FROM activation_pins GROUP BY status").all();
   const recent=await env.DB.prepare("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 10").all();
   return json({ok:true,stats:{
     institutions:await one("SELECT COUNT(*) c FROM institutions"),
     activeInstitutions:await one("SELECT COUNT(*) c FROM institutions WHERE status='active'"),
     suspendedInstitutions:await one("SELECT COUNT(*) c FROM institutions WHERE status='suspended'"),
     expiringSoon:(await env.DB.prepare("SELECT COUNT(*) c FROM institutions WHERE status='active' AND subscription_expiry IS NOT NULL AND subscription_expiry<=?").bind(soon).first()).c,
     students:await one("SELECT COUNT(*) c FROM users WHERE role='student'"),
     teachers:await one("SELECT COUNT(*) c FROM users WHERE role='teacher'"),
     institutionAdmins:await one("SELECT COUNT(*) c FROM users WHERE role='institution_admin'"),
     classes:await one("SELECT COUNT(*) c FROM classes"),
     exams:await one("SELECT COUNT(*) c FROM exams"),
     attempts:await one("SELECT COUNT(*) c FROM attempts")
    },pins:pins.results,institutions:insts.results,recentActivity:recent.results});
  }

  if(path==="/admin/institutions"&&req.method==="GET"){
   if(!user||user.role!=="super_admin")return json({error:"Super admin only"},403);
   const r=await env.DB.prepare("SELECT * FROM institutions ORDER BY created_at DESC").all();
   return json({ok:true,institutions:r.results});
  }

  if(path.startsWith("/admin/institutions/")&&req.method==="PATCH"){
   if(!user||user.role!=="super_admin")return json({error:"Super admin only"},403);
   const instId=path.split("/").pop();
   if(!["active","suspended","pending"].includes(body.status))return json({error:"Invalid status"},400);
   await env.DB.prepare("UPDATE institutions SET status=? WHERE id=?").bind(body.status,instId).run();
   await audit(env,instId,user.id,"institution_status_changed",body.status);
   return json({ok:true});
  }

  const instId=user?.institution_id;
  const isAdmin=user&&["institution_admin","super_admin"].includes(user.role);
  const isStaff=user&&["institution_admin","teacher","super_admin"].includes(user.role);

  if(path==="/dashboard"&&req.method==="GET"){
   if(!user||!instId)return json({error:"Institution user only"},403);
   const c=async q=>(await env.DB.prepare(q).bind(instId).first()).c;
   const inst=await env.DB.prepare("SELECT name,student_limit,subscription_expiry FROM institutions WHERE id=?").bind(instId).first();
   return json({ok:true,institution:inst,stats:{
    students:await c("SELECT COUNT(*) c FROM users WHERE institution_id=? AND role='student'"),
    teachers:await c("SELECT COUNT(*) c FROM users WHERE institution_id=? AND role='teacher'"),
    classes:await c("SELECT COUNT(*) c FROM classes WHERE institution_id=?"),
    subjects:await c("SELECT COUNT(*) c FROM subjects WHERE institution_id=?"),
    exams:await c("SELECT COUNT(*) c FROM exams WHERE institution_id=?")
   }});
  }

  if(path==="/users"&&req.method==="GET"){
   if(!isAdmin||!instId)return json({error:"Admin only"},403);
   const r=await env.DB.prepare("SELECT id,full_name,email,phone,role,status,created_at FROM users WHERE institution_id=? ORDER BY created_at DESC").bind(instId).all();
   return json({ok:true,users:r.results});
  }

  if(path==="/users"&&req.method==="POST"){
   if(!isAdmin||!instId)return json({error:"Admin only"},403);
   if(!["teacher","student"].includes(body.role))return json({error:"Role must be teacher or student"},400);
   if(!body.fullName||!body.email||!body.password)return json({error:"Full name, email and password required"},400);
   if(body.role==="student"){
    const inst=await env.DB.prepare("SELECT student_limit FROM institutions WHERE id=?").bind(instId).first();
    const cnt=await env.DB.prepare("SELECT COUNT(*) c FROM users WHERE institution_id=? AND role='student'").bind(instId).first();
    if(cnt.c>=(inst.student_limit||1000))return json({error:"Student limit reached: "+inst.student_limit},403);
   }
   const uid=id();
   try{
    await env.DB.prepare("INSERT INTO users(id,institution_id,full_name,email,phone,password_hash,role,status,created_at) VALUES(?,?,?,?,?,?,?,'active',?)")
     .bind(uid,instId,body.fullName,body.email.toLowerCase(),body.phone||null,await passHash(body.password),body.role,now()).run();
   }catch(e){return json({error:"Email already exists"},409)}
   return json({ok:true,id:uid,message:body.role+" created"});
  }

  if(path==="/classes"&&req.method==="GET"){
   if(!user||!instId)return json({error:"Unauthorized"},401);
   const r=await env.DB.prepare("SELECT * FROM classes WHERE institution_id=? ORDER BY name").bind(instId).all();
   return json({ok:true,classes:r.results});
  }
  if(path==="/classes"&&req.method==="POST"){
   if(!isAdmin||!instId||!body.name)return json({error:"Admin only, name required"},403);
   const cid=id();
   await env.DB.prepare("INSERT INTO classes(id,institution_id,name,created_at) VALUES(?,?,?,?)").bind(cid,instId,body.name,now()).run();
   return json({ok:true,id:cid});
  }

  if(path==="/subjects"&&req.method==="GET"){
   if(!user||!instId)return json({error:"Unauthorized"},401);
   const r=await env.DB.prepare("SELECT * FROM subjects WHERE institution_id=? ORDER BY name").bind(instId).all();
   return json({ok:true,subjects:r.results});
  }
  if(path==="/subjects"&&req.method==="POST"){
   if(!isAdmin||!instId||!body.name)return json({error:"Admin only, name required"},403);
   const sid=id();
   await env.DB.prepare("INSERT INTO subjects(id,institution_id,name,created_at) VALUES(?,?,?,?)").bind(sid,instId,body.name,now()).run();
   return json({ok:true,id:sid});
  }

  if(path==="/exams"&&req.method==="GET"){
   if(!user||!instId)return json({error:"Unauthorized"},401);
   const q=user.role==="student"
    ?"SELECT * FROM exams WHERE institution_id=? AND status='published' ORDER BY created_at DESC"
    :"SELECT * FROM exams WHERE institution_id=? ORDER BY created_at DESC";
   const r=await env.DB.prepare(q).bind(instId).all();
   return json({ok:true,exams:r.results});
  }
  if(path==="/exams"&&req.method==="POST"){
   if(!isStaff||!instId||!body.title)return json({error:"Staff only, title required"},403);
   const eid=id();
   await env.DB.prepare("INSERT INTO exams(id,institution_id,class_id,subject_id,title,duration_minutes,status,created_by,created_at) VALUES(?,?,?,?,?,?,'draft',?,?)")
    .bind(eid,instId,body.classId||null,body.subjectId||null,body.title,body.durationMinutes||30,user.id,now()).run();
   return json({ok:true,id:eid});
  }

  if(path.startsWith("/exams/")&&path.endsWith("/questions")&&req.method==="POST"){
   if(!isStaff||!instId)return json({error:"Staff only"},403);
   const eid=path.split("/")[2];
   const exam=await env.DB.prepare("SELECT id FROM exams WHERE id=? AND institution_id=?").bind(eid,instId).first();
   if(!exam)return json({error:"Exam not found"},404);
   if(!body.questionText||!body.optionA||!body.optionB||!body.optionC||!body.optionD||!["A","B","C","D"].includes(body.correctOption))
    return json({error:"Question, 4 options and correct A/B/C/D required"},400);
   const qid=id();
   await env.DB.prepare("INSERT INTO questions(id,exam_id,institution_id,question_text,option_a,option_b,option_c,option_d,correct_option,marks,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)")
    .bind(qid,eid,instId,body.questionText,body.optionA,body.optionB,body.optionC,body.optionD,body.correctOption,body.marks||1,now()).run();
   return json({ok:true,id:qid});
  }

  if(path.startsWith("/exams/")&&path.endsWith("/questions")&&req.method==="GET"){
   if(!user||!instId)return json({error:"Unauthorized"},401);
   const eid=path.split("/")[2];
   const cols=user.role==="student"?"id,question_text,option_a,option_b,option_c,option_d,marks":"*";
   const r=await env.DB.prepare(`SELECT ${cols} FROM questions WHERE exam_id=? AND institution_id=?`).bind(eid,instId).all();
   return json({ok:true,questions:r.results});
  }

  if(path.startsWith("/exams/")&&path.endsWith("/publish")&&req.method==="POST"){
   if(!isStaff||!instId)return json({error:"Staff only"},403);
   const eid=path.split("/")[2];
   const cnt=await env.DB.prepare("SELECT COUNT(*) c FROM questions WHERE exam_id=?").bind(eid).first();
   if(!cnt.c)return json({error:"Add questions before publishing"},400);
   await env.DB.prepare("UPDATE exams SET status='published' WHERE id=? AND institution_id=?").bind(eid,instId).run();
   return json({ok:true,message:"Exam published"});
  }

  if(path.startsWith("/exams/")&&path.endsWith("/submit")&&req.method==="POST"){
   if(!user||user.role!=="student"||!instId)return json({error:"Student only"},403);
   const eid=path.split("/")[2];
   const qs=await env.DB.prepare("SELECT * FROM questions WHERE exam_id=? AND institution_id=?").bind(eid,instId).all();
   if(!qs.results.length)return json({error:"No questions"},400);
   let score=0,total=0;
   const aid=id();
   const stmts=[env.DB.prepare("INSERT INTO attempts(id,exam_id,student_id,institution_id,score,total_marks,status,started_at,submitted_at) VALUES(?,?,?,?,0,0,'submitted',?,?)").bind(aid,eid,user.id,instId,now(),now())];
   for(const q of qs.results){
    total+=q.marks;
    const sel=(body.answers?.[q.id]||"").toUpperCase();
    const correct=sel===q.correct_option?1:0;
    if(correct)score+=q.marks;
    stmts.push(env.DB.prepare("INSERT INTO answers(id,attempt_id,question_id,selected_option,is_correct) VALUES(?,?,?,?,?)").bind(id(),aid,q.id,sel||null,correct));
   }
   stmts.push(env.DB.prepare("UPDATE attempts SET score=?,total_marks=? WHERE id=?").bind(score,total,aid));
   await env.DB.batch(stmts);
   return json({ok:true,score,totalMarks:total});
  }

  if(path==="/results"&&req.method==="GET"){
   if(!isStaff||!instId)return json({error:"Staff only"},403);
   const r=await env.DB.prepare("SELECT a.*,u.full_name student_name,e.title exam_title FROM attempts a JOIN users u ON u.id=a.student_id JOIN exams e ON e.id=a.exam_id WHERE a.institution_id=? ORDER BY a.submitted_at DESC").bind(instId).all();
   return json({ok:true,results:r.results});
  }

  return json({error:"Route not found"},404);
 }catch(e){return json({error:e.message},500)}
}}
