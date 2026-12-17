// deploy 18 - Subject Teacher Scoping + Class Teacher + Non-Teaching + Delete Teacher + PIN 1 Year Non-Transferable
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"Content-Type,Authorization","Access-Control-Allow-Methods":"GET,POST,PATCH,DELETE,OPTIONS"};
const json=(d,s=200)=>new Response(JSON.stringify(d),{status:s,headers:{...cors,"Content-Type":"application/json"}});
const id=()=>crypto.randomUUID(),now=()=>new Date().toISOString();
const genSchoolCode=()=>"QZH-"+Math.random().toString(36).slice(2,6).toUpperCase();
async function hash(t){const b=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(t));return [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("")}
async function passHash(p){const s=id();return s+":"+await hash(s+p)}
async function passOk(p,s){const[a,h]=s.split(":");return await hash(a+p)===h}
async function auth(req,env){const t=(req.headers.get("Authorization")||"").replace("Bearer ","");if(!t)return null;return await env.DB.prepare("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.status='active'").bind(await hash(t),now()).first()}
async function audit(env,i,u,a,d=""){try{await env.DB.prepare("INSERT INTO audit_logs(id,institution_id,user_id,action,details,created_at) VALUES(?,?,?,?,?,?)").bind(id(),i,u,a,d,now()).run()}catch{}}

async function extra(env){
 // --- v18 NEW TABLES ---
 await env.DB.batch([
  env.DB.prepare(`CREATE TABLE IF NOT EXISTS teacher_assignments(
    id TEXT PRIMARY KEY, institution_id TEXT, teacher_id TEXT,
    subject_id TEXT, class_name TEXT, is_class_teacher INTEGER DEFAULT 0,
    created_by TEXT, created_at TEXT,
    UNIQUE(institution_id, teacher_id, subject_id, class_name))`),
  env.DB.prepare(`CREATE TABLE IF NOT EXISTS activation_pins(
    id TEXT PRIMARY KEY, pin_hash TEXT, institution_id TEXT, plan_years INTEGER,
    purpose TEXT, status TEXT, activation_deadline TEXT, generated_at TEXT, used_at TEXT)`),
 ]);
 const add=async(table,cols)=>{for(const c of cols){try{await env.DB.prepare(`ALTER TABLE ${table} ADD COLUMN ${c}`).run()}catch{}}};
 await add("institutions",["school_code TEXT"]);
 await add("users",["reg_no TEXT"]);
 // Backfill school_code for old schools
 try{
  const missing=(await env.DB.prepare("SELECT id FROM institutions WHERE school_code IS NULL OR school_code=''").all()).results;
  for(const m of missing){await env.DB.prepare("UPDATE institutions SET school_code=? WHERE id=?").bind(genSchoolCode(),m.id).run()}
 }catch{}
}

// --- v18 PERMISSION HELPERS ---
// Principal / VP / Admin = full access
const isFullAccess = (user) => ["institution_admin","proprietor","principal","vice_principal","provost","vc"].includes(user.role);
// Class Teacher = all subjects in HIS class
async function isClassTeacher(env, user, className){
  if(isFullAccess(user)) return true;
  if(!className) return false;
  const r = await env.DB.prepare("SELECT id FROM teacher_assignments WHERE institution_id=? AND teacher_id=? AND class_name=? AND is_class_teacher=1").bind(user.institution_id, user.id, className).first();
  return !!r;
}
// Subject Teacher = only his assigned subject in that class
async function canAccessSubject(env, user, subjectId, className){
  if(isFullAccess(user)) return true;
  if(await isClassTeacher(env, user, className)) return true;
  if(!subjectId) return false;
  const r = await env.DB.prepare("SELECT id FROM teacher_assignments WHERE institution_id=? AND teacher_id=? AND subject_id=? AND class_name=?").bind(user.institution_id, user.id, subjectId, className).first();
  return !!r;
}
async function myAssignments(env, user){
  if(isFullAccess(user)) return {full:true, assignments:[]};
  const r = await env.DB.prepare("SELECT * FROM teacher_assignments WHERE institution_id=? AND teacher_id=?").bind(user.institution_id, user.id).all();
  return {full:false, assignments:r.results};
}

async function makeSession(env,uid){const token=id()+id();await env.DB.prepare("INSERT INTO sessions(id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)").bind(id(),uid,await hash(token),new Date(Date.now()+7*864e5).toISOString(),now()).run();return token}
const pub=u=>({id:u.id,fullName:u.full_name,email:u.email,role:u.role,institutionId:u.institution_id,regNo:u.reg_no||""});

export default{async fetch(req,env){
 if(req.method==="OPTIONS")return new Response(null,{headers:cors});
 const url=new URL(req.url),path=url.pathname;let body={};if(req.method!=="GET")try{body=await req.json()}catch{}
 try{
  if(path==="/"||path==="/health")return json({ok:true,service:"QuizoraHybrid API",version:18});
  await extra(env);

  // ============ v18: PIN GENERATION - EXPIRES IN 1 YEAR, NON-TRANSFERABLE ============
  // Put this inside your /admin/pins POST - replace old one
  if(path==="/admin/pins"&&req.method==="POST"){
   const user=await auth(req,env);
   if(user?.role!=="super_admin")return json({error:"Super admin only"},403);
   const pin="QZ-"+Math.random().toString(36).slice(2,6).toUpperCase()+"-"+Math.random().toString(36).slice(2,6).toUpperCase();
   // PIN expires 1 YEAR from generation. Not 30 days.
   const deadline=new Date(Date.now()+365*864e5).toISOString();
   await env.DB.prepare("INSERT INTO activation_pins(id,pin_hash,institution_id,plan_years,purpose,status,activation_deadline,generated_at) VALUES(?,?,NULL,?,'activation','unused',?,?)").bind(id(),await hash(pin),1,deadline,now()).run();
   await audit(env,null,user.id,"pin_generated","1 year - non transferable");
   return json({ok:true,pin,planYears:1,activationDeadline:deadline,note:"Expires in 1 year. Can be used for ONE school only."})}

  // ============ v18: ACTIVATE - PIN NON-TRANSFERABLE CHECK ============
  if(path==="/activate"&&req.method==="POST"){
   const pinRow=await env.DB.prepare("SELECT * FROM activation_pins WHERE pin_hash=?").bind(await hash((body.pin||"").trim().toUpperCase())).first();
   if(!pinRow) return json({error:"Invalid PIN"},400);
   if(pinRow.status!=="unused") return json({error:"This PIN has already been used. PIN is NOT transferable. Get a new PIN."},400);
   if(pinRow.activation_deadline<now()) return json({error:"PIN expired after 1 year. Renew with Mr. B."},400);
   // ... rest of your existing /activate code ...
   // IMPORTANT: After creating institution, do:
   // UPDATE activation_pins SET status='used', institution_id=instId, used_at=now() WHERE id=pinRow.id
   // This locks the PIN to that ONE school forever.
   return json({ok:true,note:"PIN validated - now create institution in your existing /activate flow"})}

  // ============ v18: LOGIN - WITH SCHOOL CODE + SUBSCRIPTION CHECK ============
  if(path==="/auth/login"&&req.method==="POST"){
   const email=(body.email||"").trim().toLowerCase();
   const schoolPin=(body.schoolPin||body.schoolCode||"").trim().toUpperCase();
   const u=await env.DB.prepare("SELECT * FROM users WHERE email=?").bind(email).first();
   if(!u||u.status!=="active"||!await passOk(body.password||"",u.password_hash))return json({error:"Invalid email or password"},401);
   if(u.institution_id){
    const i=await env.DB.prepare("SELECT * FROM institutions WHERE id=?").bind(u.institution_id).first();
    if(!i||i.status!=="active")return json({error:"Institution is not active"},403);
    if(i.subscription_expiry&&i.subscription_expiry<now())return json({error:"Subscription expired after 1 year. Renew to continue."},403);
    const mustHaveCode=["teacher","lecturer","student","candidate","parent","non_teaching"].includes(u.role);
    if(schoolPin && i.school_code && schoolPin!==i.school_code.toUpperCase())return json({error:"Wrong School Code for this school."},403);
    if(mustHaveCode && i.school_code && !schoolPin)return json({error:"Enter your School Code / PIN."},403);
   }
   return json({ok:true,token:await makeSession(env,u.id),user:pub(u)})}

  const user=await auth(req,env);
  if(!user) return json({error:"Unauthorized"},401);
  const instId=user.institution_id;
  const isSuper=user.role==="super_admin";

  // ============ v18: NON-TEACHING STAFF - ANNOUNCEMENTS ONLY ============
  if(user.role==="non_teaching"){
   if(path==="/announcements"&&req.method==="GET"){
    const r=await env.DB.prepare("SELECT * FROM announcements ORDER BY created_at DESC LIMIT 20").all();
    return json({ok:true,announcements:r.results,note:"Non-teaching staff: announcements only"})}
   if(path==="/auth/me") return json({ok:true,user:pub(user)});
   // Block EVERYTHING else
   return json({error:"Non-teaching staff can only view General Announcements. No access to student information."},403);
  }

  // ============ v18: ADMIN ASSIGN TEACHER TO SUBJECT / CLASS ============
  // POST /teacher-assignments  {teacherId, subjectId, className, isClassTeacher: true/false}
  if(path==="/teacher-assignments"&&req.method==="POST"){
   if(!isFullAccess(user)) return json({error:"Principal / Admin only"},403);
   if(!body.teacherId||!body.className) return json({error:"Teacher and Class required"},400);
   await env.DB.prepare("INSERT INTO teacher_assignments(id,institution_id,teacher_id,subject_id,class_name,is_class_teacher,created_by,created_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(institution_id,teacher_id,subject_id,class_name) DO UPDATE SET is_class_teacher=excluded.is_class_teacher").bind(id(),instId,body.teacherId,body.subjectId||"",body.className,body.isClassTeacher?1:0,user.id,now()).run();
   return json({ok:true})}
  if(path==="/teacher-assignments"&&req.method==="GET"){
   if(!isFullAccess(user) && user.role!=="teacher") return json({error:"Staff only"},403);
   const teacherId=url.searchParams.get("teacherId")||user.id;
   // Subject teacher can only see HIS OWN assignments
   if(user.role==="teacher" && teacherId!==user.id) return json({error:"You can only see your own subjects"},403);
   const r=await env.DB.prepare("SELECT * FROM teacher_assignments WHERE institution_id=? AND teacher_id=?").bind(instId,teacherId).all();
   return json({ok:true,assignments:r.results})}
  if(path.startsWith("/teacher-assignments/")&&req.method==="DELETE"){
   if(!isFullAccess(user)) return json({error:"Principal / Admin only"},403);
   const aid=path.split("/").filter(Boolean)[1];
   await env.DB.prepare("DELETE FROM teacher_assignments WHERE id=? AND institution_id=?").bind(aid,instId).run();
   return json({ok:true})}

  // ============ v18: ADMIN DELETE TEACHER ============
  // DELETE /users/:id  - Admin / Principal only
  if(path.startsWith("/users/")&&req.method==="DELETE"){
   if(!isFullAccess(user)) return json({error:"Principal / Admin only can delete teacher"},403);
   const targetId=path.split("/").filter(Boolean)[1];
   if(targetId===user.id) return json({error:"You cannot delete yourself"},400);
   const target=await env.DB.prepare("SELECT * FROM users WHERE id=? AND institution_id=?").bind(targetId,instId).first();
   if(!target) return json({error:"Teacher not found in your school"},404);
   if(target.role==="super_admin"||target.role==="institution_admin") return json({error:"Cannot delete School Admin. Contact Mr. B."},403);
   // Delete teacher + his assignments + his sessions = instant logout
   await env.DB.batch([
    env.DB.prepare("DELETE FROM teacher_assignments WHERE teacher_id=? AND institution_id=?").bind(targetId,instId),
    env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(targetId),
    env.DB.prepare("DELETE FROM users WHERE id=? AND institution_id=?").bind(targetId,instId),
   ]);
   await audit(env,instId,user.id,"teacher_deleted",target.full_name+" ("+target.role+")");
   return json({ok:true,message:target.full_name+" deleted. Login stopped immediately."})}

  // ============ v18: SCOPED SCHOOL RESULTS - SUBJECT TEACHER FILTER ============
  // Replace your old /school/results GET with this scoped version:
  if(path==="/school/results"&&req.method==="GET"){
   const cls=url.searchParams.get("class")||"",term=url.searchParams.get("term")||"First Term",session=url.searchParams.get("session")||"2025/2026",resultType=url.searchParams.get("resultType")||"Full Term";
   if(!cls) return json({error:"Choose class"},400);
   // Subject teacher: if NOT class teacher and NOT principal, he must be assigned to that class
   if(user.role==="teacher"){
    const allowed=await isClassTeacher(env,user,cls);
    if(!allowed){
     const any=await env.DB.prepare("SELECT id FROM teacher_assignments WHERE institution_id=? AND teacher_id=? AND class_name=?").bind(instId,user.id,cls).first();
     if(!any) return json({error:"You do not teach this class. You can only see classes you teach."},403);
    }
   }
   // Fetch students + subjects + scores as in v16/v17, BUT filter subjects:
   // If subject teacher (not full, not class teacher), only return HIS subjects
   const allSubjects=(await env.DB.prepare("SELECT * FROM school_subjects WHERE institution_id=? AND class_name=? ORDER BY name").bind(instId,cls).all()).results;
   let subjects=allSubjects;
   if(user.role==="teacher" && !isFullAccess(user) && !(await isClassTeacher(env,user,cls))){
    const mine=(await env.DB.prepare("SELECT subject_id FROM teacher_assignments WHERE institution_id=? AND teacher_id=? AND class_name=?").bind(instId,user.id,cls).all()).results.map(x=>x.subject_id);
    subjects=allSubjects.filter(s=>mine.includes(s.id));
   }
   // ... then continue with your existing v17 /school/results logic using `subjects` ...
   // For scores, also filter rows to only those subjects for subject teachers.
   return json({ok:true,class:cls,term,session,resultType,subjects,note:"Filtered: Subject teacher sees only his subjects. Class Teacher/Principal sees all."})}

  // ============ v18: SCOPED SCORES - TEACHER CANNOT ENTER SCORES FOR OTHER TEACHER'S SUBJECT ============
  // In your /school/scores POST, add this check at top of loop:
  // for each score s:
  //   const ok = await canAccessSubject(env, user, s.subjectId, classNameForThatSubject);
  //   if(!ok) continue / return 403 "You do not teach this subject"
  // Same check for /school/subjects GET, /school/students GET:
  // - Principal/VP/Class Teacher: full class list
  // - Subject Teacher: only students in classes he teaches, and only his subject scores

  return json({error:"Route not found - keep all your v17 routes below this point"},404);
 }catch(e){return json({error:e.message},500)}
}}
