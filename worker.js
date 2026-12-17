// deploy 19 - Alphabetical + Parent Passkey + Full Student Profile + School Docs + Timetables
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"Content-Type,Authorization","Access-Control-Allow-Methods":"GET,POST,PATCH,DELETE,OPTIONS"};
const json=(d,s=200)=>new Response(JSON.stringify(d),{status:s,headers:{...cors,"Content-Type":"application/json"}});
const id=()=>crypto.randomUUID(),now=()=>new Date().toISOString();
const genSchoolCode=()=>"QZH-"+Math.random().toString(36).slice(2,6).toUpperCase();
const genPasskey=()=>"CHD-"+Math.random().toString(36).slice(2,7).toUpperCase();
async function hash(t){const b=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(t));return [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("")}
async function passHash(p){const s=id();return s+":"+await hash(s+p)}
async function passOk(p,s){const[a,h]=s.split(":");return await hash(a+p)===h}
async function auth(req,env){const t=(req.headers.get("Authorization")||"").replace("Bearer ","");if(!t)return null;return await env.DB.prepare("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.status='active'").bind(await hash(t),now()).first()}
async function audit(env,i,u,a,d=""){try{await env.DB.prepare("INSERT INTO audit_logs(id,institution_id,user_id,action,details,created_at) VALUES(?,?,?,?,?,?)").bind(id(),i,u,a,d,now()).run()}catch{}}

// Split "John Chidi Okafor" -> first, middle, surname for alphabetical sorting
function splitName(full){
  const p=(full||"").trim().split(/\s+/);
  return {firstName:p[0]||"", middleName:p.length>2?p.slice(1,-1).join(" "):(p[1]||""), surname:p.length>1?p[p.length-1]:""};
}
// Alphabetical: First -> Middle -> Surname
const ORDER_BY_NAME = "ORDER BY first_name ASC, middle_name ASC, surname ASC, full_name ASC";

async function extra(env){
 await env.DB.batch([
  // School documents - visible to everyone in that school
  env.DB.prepare(`CREATE TABLE IF NOT EXISTS school_documents(
    id TEXT PRIMARY KEY, institution_id TEXT, kind TEXT, title TEXT, data_url TEXT, file_name TEXT,
    class_name TEXT, created_by TEXT, created_at TEXT, updated_at TEXT)`),
  env.DB.prepare(`CREATE TABLE IF NOT EXISTS teacher_assignments(
    id TEXT PRIMARY KEY, institution_id TEXT, teacher_id TEXT, subject_id TEXT, class_name TEXT,
    is_class_teacher INTEGER DEFAULT 0, created_by TEXT, created_at TEXT,
    UNIQUE(institution_id, teacher_id, subject_id, class_name))`),
 ]);
 const add=async(table,cols)=>{for(const c of cols){try{await env.DB.prepare(`ALTER TABLE ${table} ADD COLUMN ${c}`).run()}catch{}}};
 await add("institutions",["school_code TEXT"]);
 await add("users",["reg_no TEXT","first_name TEXT","middle_name TEXT","surname TEXT"]);
 // --- v19: Full student profile fields ---
 await add("school_students",["first_name TEXT","middle_name TEXT","surname TEXT",
   "date_of_birth TEXT","contact_address TEXT","parent_name TEXT","parent_phone TEXT",
   "parent_occupation TEXT","village TEXT","lga_origin TEXT","state_origin TEXT",
   "religion TEXT","birth_order TEXT","passport_url TEXT","parent_passkey TEXT","parent_passkey_hash TEXT"]);
 await add("uni_students",["first_name TEXT","middle_name TEXT","surname TEXT",
   "date_of_birth TEXT","contact_address TEXT","parent_name TEXT","parent_phone TEXT",
   "parent_occupation TEXT","village TEXT","lga_origin TEXT","state_origin TEXT",
   "religion TEXT","birth_order TEXT","passport_url TEXT","parent_passkey TEXT","parent_passkey_hash TEXT"]);
 // Backfill first/middle/surname for old records
 try{
  const old=(await env.DB.prepare("SELECT id,full_name FROM school_students WHERE first_name IS NULL OR first_name=''").all()).results;
  for(const s of old){const n=splitName(s.full_name); await env.DB.prepare("UPDATE school_students SET first_name=?,middle_name=?,surname=? WHERE id=?").bind(n.firstName,n.middleName,n.surname,s.id).run()}
  const oldU=(await env.DB.prepare("SELECT id,full_name FROM users WHERE first_name IS NULL OR first_name=''").all()).results;
  for(const s of oldU){const n=splitName(s.full_name); await env.DB.prepare("UPDATE users SET first_name=?,middle_name=?,surname=? WHERE id=?").bind(n.firstName,n.middleName,n.surname,s.id).run()}
 }catch{}
}
async function makeSession(env,uid){const token=id()+id();await env.DB.prepare("INSERT INTO sessions(id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)").bind(id(),uid,await hash(token),new Date(Date.now()+7*864e5).toISOString(),now()).run();return token}
const pub=u=>({id:u.id,fullName:u.full_name,firstName:u.first_name||"",middleName:u.middle_name||"",surname:u.surname||"",email:u.email,role:u.role,institutionId:u.institution_id,regNo:u.reg_no||""});
const isFullAccess=(user)=>["institution_admin","proprietor","principal","vice_principal","provost","vc"].includes(user?.role);

export default{async fetch(req,env){
 if(req.method==="OPTIONS")return new Response(null,{headers:cors});
 const url=new URL(req.url),path=url.pathname;let body={};if(req.method!=="GET")try{body=await req.json()}catch{}
 try{
  if(path==="/"||path==="/health")return json({ok:true,service:"QuizoraHybrid API",version:19});
  await extra(env);

  // ============ v19: PARENT LOGIN WITH CHILD PASSKEY ============
  // POST /auth/parent-login { schoolCode, regNo, parentPasskey }
  // Parent does NOT use email/password. Only RegNo + Passkey for THAT child.
  if(path==="/auth/parent-login"&&req.method==="POST"){
   const schoolCode=(body.schoolCode||body.schoolPin||"").trim().toUpperCase();
   const regNo=(body.regNo||"").trim().toUpperCase();
   const passkey=(body.parentPasskey||body.passkey||"").trim().toUpperCase();
   if(!schoolCode||!regNo||!passkey) return json({error:"School Code, Child Reg No and Parent Passkey required"},400);
   const inst=await env.DB.prepare("SELECT * FROM institutions WHERE upper(school_code)=? AND status='active'").bind(schoolCode).first();
   if(!inst) return json({error:"Wrong School Code"},403);
   if(inst.subscription_expiry&&inst.subscription_expiry<now()) return json({error:"Subscription expired. Renew."},403);
   const st=await env.DB.prepare("SELECT * FROM school_students WHERE institution_id=? AND upper(reg_no)=?").bind(inst.id,regNo).first();
   if(!st) return json({error:"Child Reg No not found in this school"},404);
   // Passkey is stored hashed - compare hash
   if(!st.parent_passkey_hash || await hash(passkey)!==st.parent_passkey_hash) return json({error:"Wrong Parent Passkey for this child. Ask Principal."},403);
   // Create / find parent user linked to THIS child only
   let parent=await env.DB.prepare("SELECT * FROM users WHERE institution_id=? AND role='parent' AND reg_no=?").bind(inst.id,regNo).first();
   if(!parent){
    const pid=id();
    await env.DB.prepare("INSERT INTO users(id,institution_id,full_name,email,phone,password_hash,role,status,created_at,reg_no,first_name,middle_name,surname) VALUES(?,?,?,?,?,?,?,?, 'parent','active',?,?,?, ?,?,?)")
      .bind(pid,inst.id,"Parent of "+st.full_name,("parent."+regNo.toLowerCase()+"@"+inst.id.slice(0,8)+".school"),st.parent_phone||"",await passHash(passkey),now(),regNo,st.first_name,st.middle_name,st.surname).run();
    parent=await env.DB.prepare("SELECT * FROM users WHERE id=?").bind(pid).first();
   }
   const token=await makeSession(env,parent.id);
   return json({ok:true,token,user:pub(parent),child:{id:st.id,fullName:st.full_name,regNo:st.reg_no,className:st.class_name,passportUrl:st.passport_url||""},message:"Welcome Parent. You can only see "+st.full_name})}

  // ============ v19: NORMAL LOGIN - keep v18 logic, add alphabetical + school code ============
  if(path==="/auth/login"&&req.method==="POST"){
   const email=(body.email||"").trim().toLowerCase();
   const schoolPin=(body.schoolPin||body.schoolCode||"").trim().toUpperCase();
   const u=await env.DB.prepare("SELECT * FROM users WHERE email=?").bind(email).first();
   if(!u||u.status!=="active"||!await passOk(body.password||"",u.password_hash))return json({error:"Invalid email or password"},401);
   if(u.institution_id){
    const i=await env.DB.prepare("SELECT * FROM institutions WHERE id=?").bind(u.institution_id).first();
    if(!i||i.status!=="active")return json({error:"Institution is not active"},403);
    if(i.subscription_expiry&&i.subscription_expiry<now())return json({error:"Subscription expired after 1 year. Renew."},403);
    const mustHaveCode=["teacher","lecturer","student","candidate","parent","non_teaching"].includes(u.role);
    if(schoolPin && i.school_code && schoolPin!==i.school_code.toUpperCase())return json({error:"Wrong School Code."},403);
    if(mustHaveCode && i.school_code && !schoolPin)return json({error:"Enter your School Code / PIN."},403);
   }
   return json({ok:true,token:await makeSession(env,u.id),user:pub(u)})}

  const user=await auth(req,env);
  if(!user) return json({error:"Unauthorized"},401);
  const instId=user.institution_id;

  // Non-teaching: announcements + school documents only
  if(user.role==="non_teaching"){
   if(path==="/announcements"&&req.method==="GET"){const r=await env.DB.prepare("SELECT * FROM announcements ORDER BY created_at DESC LIMIT 20").all();return json({ok:true,announcements:r.results})}
   if(path==="/school/documents"&&req.method==="GET"){const r=await env.DB.prepare("SELECT * FROM school_documents WHERE institution_id=? ORDER BY kind,created_at DESC").bind(instId).all();return json({ok:true,documents:r.results})}
   if(path==="/auth/me") return json({ok:true,user:pub(user)});
   return json({error:"Non-teaching staff: Announcements + School Documents only."},403);
  }

  // ============ v19: SCHOOL DOCUMENTS - Principal Uploads, Everyone Sees ============
  // kinds: school_policy, code_of_conduct, class_timetable, exam_timetable
  if(path==="/school/documents"&&req.method==="GET"){
   const kind=url.searchParams.get("kind")||"", cls=url.searchParams.get("class")||"";
   let q="SELECT * FROM school_documents WHERE institution_id=?", args=[instId];
   if(kind){q+=" AND kind=?"; args.push(kind)}
   if(cls){q+=" AND (class_name=? OR class_name='' OR class_name IS NULL)"; args.push(cls)}
   q+=" ORDER BY kind, created_at DESC";
   const r=await env.DB.prepare(q).bind(...args).all();
   return json({ok:true,documents:r.results})}
  if(path==="/school/documents"&&req.method==="POST"){
   if(!isFullAccess(user)) return json({error:"Principal / Admin only can upload school documents"},403);
   const kinds=["school_policy","code_of_conduct","class_timetable","exam_timetable"];
   if(!kinds.includes(body.kind)) return json({error:"Kind must be: school_policy, code_of_conduct, class_timetable, exam_timetable"},400);
   if(!body.dataUrl||!body.dataUrl.startsWith("data:")) return json({error:"Upload a file (PDF / Image)"},400);
   if(body.dataUrl.length>1500000) return json({error:"File too large. Keep under 1MB"},400);
   await env.DB.prepare("INSERT INTO school_documents(id,institution_id,kind,title,data_url,file_name,class_name,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)")
     .bind(id(),instId,body.kind,body.title||body.kind,body.dataUrl,body.fileName||"",body.className||"",user.id,now(),now()).run();
   await audit(env,instId,user.id,"school_document_uploaded",body.kind+" "+(body.title||""));
   return json({ok:true})}
  if(path.startsWith("/school/documents/")&&req.method==="DELETE"){
   if(!isFullAccess(user)) return json({error:"Principal / Admin only"},403);
   const did=path.split("/").filter(Boolean)[2];
   await env.DB.prepare("DELETE FROM school_documents WHERE id=? AND institution_id=?").bind(did,instId).run();
   return json({ok:true})}

  // ============ v19: CREATE / UPDATE STUDENT WITH FULL PROFILE + PARENT PASSKEY ============
  // POST /school/students  - Principal / Teacher creates student with full details
  // Body: fullName, regNo, className, gender, dateOfBirth, contactAddress, parentName, parentPhone, parentOccupation, village, lgaOrigin, stateOrigin, religion, birthOrder, passportUrl
  if(path==="/school/students"&&req.method==="POST"){
   if(!isFullAccess(user) && user.role!=="teacher") return json({error:"Staff only"},403);
   const list=Array.isArray(body.students)?body.students:[body];
   let saved=0,skipped=0; const created=[];
   for(const s of list){
    const name=(s.fullName||s.full_name||"").trim(), reg=(s.regNo||s.reg_no||"").trim().toUpperCase(), cls=(s.className||s.class_name||"").trim();
    if(!name||!reg||!cls){skipped++;continue}
    const n=splitName(name);
    // If student already has passkey, keep it. If new, generate one.
    const existing=await env.DB.prepare("SELECT parent_passkey,parent_passkey_hash FROM school_students WHERE institution_id=? AND reg_no=?").bind(instId,reg).first();
    let passkey=existing?.parent_passkey||genPasskey();
    let passHashVal=existing?.parent_passkey_hash||await hash(passkey);
    await env.DB.prepare(`INSERT INTO school_students(id,institution_id,full_name,first_name,middle_name,surname,reg_no,class_name,gender,created_by,created_at,email,fee_amount,amount_paid,clearance_status,fee_session,date_of_birth,contact_address,parent_name,parent_phone,parent_occupation,village,lga_origin,state_origin,religion,birth_order,passport_url,parent_passkey,parent_passkey_hash)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(institution_id,reg_no) DO UPDATE SET full_name=excluded.full_name,first_name=excluded.first_name,middle_name=excluded.middle_name,surname=excluded.surname,class_name=excluded.class_name,gender=excluded.gender,email=COALESCE(excluded.email,school_students.email),date_of_birth=excluded.date_of_birth,contact_address=excluded.contact_address,parent_name=excluded.parent_name,parent_phone=excluded.parent_phone,parent_occupation=excluded.parent_occupation,village=excluded.village,lga_origin=excluded.lga_origin,state_origin=excluded.state_origin,religion=excluded.religion,birth_order=excluded.birth_order,passport_url=COALESCE(excluded.passport_url,school_students.passport_url)`)
      .bind(id(),instId,name,n.firstName,n.middleName,n.surname,reg,cls,(s.gender||"").trim(),user.id,now(),(s.email||"").trim().toLowerCase()||null,Number(s.feeAmount||0),Number(s.amountPaid||0),s.clearanceStatus||"not_cleared",s.feeSession||null,
        s.dateOfBirth||s.date_of_birth||"", s.contactAddress||s.contact_address||"", s.parentName||s.parent_name||"", s.parentPhone||s.parent_phone||"", s.parentOccupation||s.parent_occupation||"",
        s.village||"", s.lgaOrigin||s.lga_origin||"", s.stateOrigin||s.state_origin||"", s.religion||"", s.birthOrder||s.birth_order||"", s.passportUrl||s.passport_url||"", passkey, passHashVal).run();
    saved++; created.push({regNo:reg,fullName:name,parentPasskey:passkey});
   }
   return json({ok:true,saved,skipped,created,note:"Give each Parent Passkey to ONLY that child's parent. Never share."})}

  // Regenerate Parent Passkey for ONE student - Principal only
  if(path.startsWith("/school/students/")&&path.endsWith("/parent-passkey")&&req.method==="POST"){
   if(!isFullAccess(user)) return json({error:"Principal / Admin only"},403);
   const sid=path.split("/").filter(Boolean)[2];
   const st=await env.DB.prepare("SELECT * FROM school_students WHERE id=? AND institution_id=?").bind(sid,instId).first();
   if(!st) return json({error:"Student not found"},404);
   const passkey=genPasskey();
   await env.DB.prepare("UPDATE school_students SET parent_passkey=?,parent_passkey_hash=? WHERE id=?").bind(passkey,await hash(passkey),sid).run();
   await audit(env,instId,user.id,"parent_passkey_regenerated",st.reg_no);
   return json({ok:true,regNo:st.reg_no,fullName:st.full_name,parentPasskey:passkey})}

  // ============ v19: ALPHABETICAL LISTS ============
  if(path==="/school/students"&&req.method==="GET"){
   // Teacher sees only his classes - keep v18 scoping in HTML, but ordering is alphabetical
   const cls=url.searchParams.get("class")||"";
   let q=`SELECT * FROM school_students WHERE institution_id=?`, args=[instId];
   if(cls){q+=" AND class_name=?"; args.push(cls)}
   q+=" "+ORDER_BY_NAME;
   const r=await env.DB.prepare(q).bind(...args).all();
   // Never send parent passkey HASH to frontend. Send passkey only to Principal/Admin.
   const students=r.results.map(s=>{
     const {parent_passkey_hash, ...rest}=s;
     if(!isFullAccess(user)) delete rest.parent_passkey;
     return rest;
   });
   return json({ok:true,students})}

  if(path==="/users"&&req.method==="GET"){
   if(!isFullAccess(user)) return json({error:"Admin only"},403);
   const r=await env.DB.prepare(`SELECT id,full_name,first_name,middle_name,surname,email,phone,role,status,reg_no,created_at FROM users WHERE institution_id=? ${ORDER_BY_NAME}`).bind(instId).all();
   return json({ok:true,users:r.results})}

  // ============ v19: PARENT SEES ONLY HIS OWN CHILD ============
  if(path==="/parent/my-child"&&req.method==="GET"){
   if(user.role!=="parent") return json({error:"Parent only"},403);
   const st=await env.DB.prepare("SELECT * FROM school_students WHERE institution_id=? AND upper(reg_no)=upper(?)").bind(instId,user.reg_no).first();
   if(!st) return json({error:"Child not linked"},404);
   const {parent_passkey,parent_passkey_hash,...safe}=st;
   return json({ok:true,child:safe})}

  // Keep ALL your v18 routes below here:
  // - /teacher-assignments, DELETE /users/:id, /school/results scoped, /school/scores scoped,
  // - /school/documents above already handles timetables/policy,
  // - /dashboard, /classes, /subjects, /school/subjects, /school/payments, /school/receipt, /uni/*, /exams, /results
  // IMPORTANT: In those v18 routes, change every ORDER BY full_name to ORDER BY first_name, middle_name, surname
  // And in /users POST, split name into first/middle/surname before INSERT.

  return json({error:"Route not found - keep v18 routes below"},404);
 }catch(e){return json({error:e.message},500)}
}}
