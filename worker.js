// deploy 17 - v16 + School PIN / School Code for Teachers + Multi-Tenant Lock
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
 await env.DB.batch([
  env.DB.prepare("CREATE TABLE IF NOT EXISTS payments(id TEXT PRIMARY KEY,institution_id TEXT,amount REAL,method TEXT,reference TEXT,note TEXT,created_at TEXT)"),
  env.DB.prepare("CREATE TABLE IF NOT EXISTS announcements(id TEXT PRIMARY KEY,title TEXT,message TEXT,created_by TEXT,created_at TEXT)"),
  env.DB.prepare("CREATE TABLE IF NOT EXISTS uni_students(id TEXT PRIMARY KEY,institution_id TEXT,full_name TEXT,reg_no TEXT,department TEXT,level TEXT,created_by TEXT,created_at TEXT,UNIQUE(institution_id,reg_no))"),
  env.DB.prepare("CREATE TABLE IF NOT EXISTS uni_courses(id TEXT PRIMARY KEY,institution_id TEXT,code TEXT,title TEXT,credit_units REAL,semester TEXT,session TEXT,level TEXT,department TEXT,lecturer_id TEXT,created_at TEXT,approval_status TEXT DEFAULT 'draft',submitted_by TEXT,submitted_at TEXT,approved_by TEXT,approved_at TEXT,approval_note TEXT,UNIQUE(institution_id,code,session,semester))"),
  env.DB.prepare("CREATE TABLE IF NOT EXISTS uni_scores(id TEXT PRIMARY KEY,institution_id TEXT,student_id TEXT,course_id TEXT,ca_score REAL,exam_score REAL,total_score REAL,grade TEXT,grade_point REAL,created_by TEXT,created_at TEXT,updated_at TEXT,UNIQUE(student_id,course_id))"),
  env.DB.prepare("CREATE TABLE IF NOT EXISTS uni_approval_assets(id TEXT PRIMARY KEY,institution_id TEXT,user_id TEXT,kind TEXT,data_url TEXT,created_at TEXT,updated_at TEXT,UNIQUE(institution_id,user_id,kind))"),
  env.DB.prepare("CREATE TABLE IF NOT EXISTS school_students(id TEXT PRIMARY KEY,institution_id TEXT,full_name TEXT,reg_no TEXT,class_name TEXT,gender TEXT,created_by TEXT,created_at TEXT,UNIQUE(institution_id,reg_no))"),
  env.DB.prepare("CREATE TABLE IF NOT EXISTS school_subjects(id TEXT PRIMARY KEY,institution_id TEXT,name TEXT,class_name TEXT,created_at TEXT,UNIQUE(institution_id,name,class_name))"),
  env.DB.prepare("CREATE TABLE IF NOT EXISTS school_scores(id TEXT PRIMARY KEY,institution_id TEXT,student_id TEXT,subject_id TEXT,term TEXT,session TEXT,ca1 REAL,ca2 REAL,ca3 REAL,assignment REAL,exam REAL,total REAL,percentage REAL,grade TEXT,remark TEXT,created_by TEXT,created_at TEXT,updated_at TEXT,UNIQUE(student_id,subject_id,term,session))"),
  env.DB.prepare("CREATE TABLE IF NOT EXISTS school_scores2(id TEXT PRIMARY KEY,institution_id TEXT,student_id TEXT,subject_id TEXT,term TEXT,session TEXT,result_type TEXT,ca1 REAL,ca2 REAL,ca3 REAL,assignment REAL,exam REAL,total REAL,max_score REAL,percentage REAL,grade TEXT,remark TEXT,created_by TEXT,created_at TEXT,updated_at TEXT,UNIQUE(student_id,subject_id,term,session,result_type))"),
  env.DB.prepare("CREATE TABLE IF NOT EXISTS school_approvals(id TEXT PRIMARY KEY,institution_id TEXT,class_name TEXT,term TEXT,session TEXT,result_type TEXT,status TEXT,submitted_by TEXT,submitted_at TEXT,approved_by TEXT,approved_at TEXT,note TEXT,UNIQUE(institution_id,class_name,term,session,result_type))"),
  env.DB.prepare("CREATE TABLE IF NOT EXISTS school_payments(id TEXT PRIMARY KEY,institution_id TEXT,student_id TEXT,amount REAL,method TEXT,reference TEXT,note TEXT,created_by TEXT,created_at TEXT)"),
  env.DB.prepare("CREATE TABLE IF NOT EXISTS school_reports(id TEXT PRIMARY KEY,institution_id TEXT,student_id TEXT,term TEXT,session TEXT,days_open REAL,days_present REAL,teacher_comment TEXT,head_comment TEXT,behaviour TEXT,created_by TEXT,updated_at TEXT,UNIQUE(student_id,term,session))")]);
 const add=async(table,cols)=>{for(const c of cols){try{await env.DB.prepare(`ALTER TABLE ${table} ADD COLUMN ${c}`).run()}catch{}}};
 await add("institutions",["school_code TEXT"]);
 await add("uni_courses",["approval_status TEXT DEFAULT 'draft'","submitted_by TEXT","submitted_at TEXT","approved_by TEXT","approved_at TEXT","approval_note TEXT"]);
 await add("users",["reg_no TEXT"]);
 await add("uni_students",["user_id TEXT","email TEXT","fee_amount REAL DEFAULT 0","amount_paid REAL DEFAULT 0","clearance_status TEXT DEFAULT 'not_cleared'","fee_session TEXT","fee_note TEXT"]);
 await add("school_students",["user_id TEXT","email TEXT","fee_amount REAL DEFAULT 0","amount_paid REAL DEFAULT 0","clearance_status TEXT DEFAULT 'not_cleared'","fee_session TEXT","fee_note TEXT","gender TEXT"]);
 await add("school_reports",["closed_date TEXT","resumption_date TEXT","promoted TEXT","days_open REAL","days_present REAL"]);
 // Backfill School Code for old schools
 try{
  const missing=(await env.DB.prepare("SELECT id FROM institutions WHERE school_code IS NULL OR school_code=''").all()).results;
  for(const m of missing){await env.DB.prepare("UPDATE institutions SET school_code=? WHERE id=?").bind(genSchoolCode(),m.id).run()}
 }catch{}
 try{await env.DB.prepare("UPDATE uni_courses SET approval_status='draft' WHERE approval_status IS NULL").run()}catch{}
 try{await env.DB.prepare("INSERT INTO school_scores2(id,institution_id,student_id,subject_id,term,session,result_type,ca1,ca2,ca3,assignment,exam,total,max_score,percentage,grade,remark,created_by,created_at,updated_at) SELECT id,institution_id,student_id,subject_id,term,session,'Full Term',ca1,ca2,ca3,assignment,exam,total,100,percentage,grade,remark,created_by,created_at,updated_at FROM school_scores ON CONFLICT(student_id,subject_id,term,session,result_type) DO NOTHING").run()}catch{}
}
async function makeSession(env,uid){const token=id()+id();await env.DB.prepare("INSERT INTO sessions(id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)").bind(id(),uid,await hash(token),new Date(Date.now()+7*864e5).toISOString(),now()).run();return token}
const pub=u=>({id:u.id,fullName:u.full_name,email:u.email,role:u.role,institutionId:u.institution_id,regNo:u.reg_no||""});
function gradeOf(t){t=Number(t);if(t>=70)return["A",5];if(t>=60)return["B",4];if(t>=50)return["C",3];if(t>=45)return["D",2];if(t>=40)return["E",1];return["F",0]}
function schoolGrade(t){t=Number(t);if(t>=70)return["A","Excellent"];if(t>=60)return["B","Very Good"];if(t>=50)return["C","Good"];if(t>=45)return["D","Fair"];if(t>=40)return["E","Pass"];return["F","Fail"]}
function classOf(c){if(c>=4.5)return"First Class";if(c>=3.5)return"Second Class Upper";if(c>=2.4)return"Second Class Lower";if(c>=1.5)return"Third Class";if(c>=1)return"Pass";return"Fail"}
function calcGpa(a){const cu=a.reduce((x,r)=>x+Number(r.credit_units),0),qp=a.reduce((x,r)=>x+Number(r.credit_units)*Number(r.grade_point),0);return cu?Math.round(qp/cu*100)/100:0}
function feeInfo(s){const fee=Number(s.fee_amount||0),paid=Number(s.amount_paid||0),balance=Math.max(0,fee-paid);const cleared=s.clearance_status==="cleared"||(fee>0&&balance<=0);return{feeAmount:fee,amountPaid:paid,balance,cleared,clearanceStatus:cleared?"cleared":"not_cleared",feeSession:s.fee_session||"",feeNote:s.fee_note||""}}
function rankOf(list,key,id){const sorted=[...list].sort((a,b)=>Number(b[key])-Number(a[key]));let rank=0,prev=null;for(let i=0;i<sorted.length;i++){if(prev===null||Number(sorted[i][key])!==prev){rank=i+1;prev=Number(sorted[i][key])}if(sorted[i].id===id||sorted[i].student_id===id)return rank}return null}
async function assetsFor(env,instId,uid){
 if(!uid)return{userId:"",name:"",role:"",signature:"",seal:"",schoolLogo:""};
 const p=await env.DB.prepare("SELECT full_name,role FROM users WHERE id=?").bind(uid).first();
 const assets=(await env.DB.prepare("SELECT kind,data_url FROM uni_approval_assets WHERE institution_id=? AND user_id=?").bind(instId,uid).all()).results;
 return{userId:uid,name:p?.full_name||"",role:p?.role||"",signature:assets.find(x=>x.kind==="signature")?.data_url||"",seal:assets.find(x=>x.kind==="seal")?.data_url||"",schoolLogo:assets.find(x=>x.kind==="school_logo")?.data_url||""};
}
async function schoolLogoFor(env,instId){
 const r=await env.DB.prepare("SELECT data_url FROM uni_approval_assets WHERE institution_id=? AND kind='school_logo' ORDER BY updated_at DESC LIMIT 1").bind(instId).first();
 return r?.data_url||"";
}
async function transcriptData(env,instId,st){
 const inst=await env.DB.prepare("SELECT name,type FROM institutions WHERE id=?").bind(instId).first();
 const rows=(await env.DB.prepare("SELECT sc.*,c.code,c.title,c.credit_units,c.semester,c.session,c.approval_status,c.approved_at,c.approved_by,c.submitted_by,c.submitted_at,c.lecturer_id FROM uni_scores sc JOIN uni_courses c ON c.id=sc.course_id WHERE sc.institution_id=? AND sc.student_id=? AND c.approval_status='approved' ORDER BY c.session,c.semester,c.code").bind(instId,st.id).all()).results;
 const groups={};
 for(const r of rows){const k=r.session+"|"+r.semester;if(!groups[k])groups[k]={session:r.session,semester:r.semester,scores:[],gpa:0};groups[k].scores.push(r)}
 for(const k in groups)groups[k].gpa=calcGpa(groups[k].scores);
 let approvalAssets=[],lecturerAssets=[];
 for(const aid of [...new Set(rows.map(r=>r.approved_by).filter(Boolean))])approvalAssets.push(await assetsFor(env,instId,aid));
 for(const lid of [...new Set(rows.map(r=>r.submitted_by||r.lecturer_id).filter(Boolean))])lecturerAssets.push(await assetsFor(env,instId,lid));
 const cgpa=calcGpa(rows);
 return{ok:true,institution:inst,student:st,fees:feeInfo(st),semesters:Object.values(groups),cgpa,degreeClass:classOf(cgpa),approvalAssets,lecturerAssets,printedAt:now()};
}
async function findMyStudent(env,user,table){
 if(!user?.institution_id)return null;
 let st=await env.DB.prepare(`SELECT * FROM ${table} WHERE institution_id=? AND user_id=?`).bind(user.institution_id,user.id).first();
 if(!st&&user.reg_no)st=await env.DB.prepare(`SELECT * FROM ${table} WHERE institution_id=? AND upper(reg_no)=upper(?)`).bind(user.institution_id,user.reg_no).first();
 if(!st)st=await env.DB.prepare(`SELECT * FROM ${table} WHERE institution_id=? AND lower(email)=lower(?)`).bind(user.institution_id,user.email).first();
 if(st&&st.user_id!==user.id&&user.role!=="parent"){await env.DB.prepare(`UPDATE ${table} SET user_id=?,email=? WHERE id=?`).bind(user.id,user.email,st.id).run();st.user_id=user.id;st.email=user.email}
 return st;
}
async function schoolReportData(env,instId,st,term,session,resultType){
 const inst=await env.DB.prepare("SELECT name,type FROM institutions WHERE id=?").bind(instId).first();
 const rows=(await env.DB.prepare("SELECT sc.*,sub.name subject_name FROM school_scores2 sc JOIN school_subjects sub ON sub.id=sc.subject_id WHERE sc.institution_id=? AND sc.student_id=? AND sc.term=? AND sc.session=? AND sc.result_type=? ORDER BY sub.name").bind(instId,st.id,term,session,resultType).all()).results;
 const all=(await env.DB.prepare("SELECT sc.*,sub.name subject_name FROM school_scores2 sc JOIN school_subjects sub ON sub.id=sc.subject_id JOIN school_students s ON s.id=sc.student_id WHERE sc.institution_id=? AND s.class_name=? AND sc.term=? AND sc.session=? AND sc.result_type=?").bind(instId,st.class_name,term,session,resultType).all()).results;
 const classmates=(await env.DB.prepare("SELECT * FROM school_students WHERE institution_id=? AND class_name=?").bind(instId,st.class_name).all()).results;
 const classTotals=classmates.map(c=>{const mine=all.filter(x=>x.student_id===c.id);return{id:c.id,average:mine.length?mine.reduce((a,x)=>a+Number(x.percentage),0)/mine.length:0}});
 const classAverage=classTotals.length?classTotals.reduce((a,x)=>a+x.average,0)/classTotals.length:0;
 const subjectAverages={};for(const r of rows){const mine=all.filter(x=>x.subject_id===r.subject_id);subjectAverages[r.subject_id]=mine.length?Math.round(mine.reduce((a,x)=>a+Number(x.percentage),0)/mine.length*100)/100:0}
 const scores=rows.map(r=>({...r,subjectAverage:subjectAverages[r.subject_id],subjectPosition:rankOf(all.filter(x=>x.subject_id===r.subject_id),"percentage",r.student_id)}));
 const total=scores.reduce((a,x)=>a+Number(x.total),0),maxTotal=scores.reduce((a,x)=>a+Number(x.max_score||100),0),percentage=scores.length?Math.round(scores.reduce((a,x)=>a+Number(x.percentage),0)/scores.length*100)/100:0;
 const report=await env.DB.prepare("SELECT * FROM school_reports WHERE institution_id=? AND student_id=? AND term=? AND session=?").bind(instId,st.id,term,session).first();
 const approval=await env.DB.prepare("SELECT * FROM school_approvals WHERE institution_id=? AND class_name=? AND term=? AND session=? AND result_type=?").bind(instId,st.class_name,term,session,resultType).first();
 const attendance=report&&Number(report.days_open)>0?Math.round(Number(report.days_present)/Number(report.days_open)*100*100)/100:0;
 return{ok:true,institution:inst,schoolLogo:await schoolLogoFor(env,instId),student:st,fees:feeInfo(st),term,session,resultType,scores,total,maxTotal,percentage,totalAverage:percentage,classAverage:Math.round(classAverage*100)/100,classPosition:rankOf(classTotals,"average",st.id),classSize:classmates.length,report:report||null,attendancePercentage:attendance,approval:approval||{status:"draft"},teacherAssets:approval?.submitted_by?await assetsFor(env,instId,approval.submitted_by):null,principalAssets:approval?.approved_by?await assetsFor(env,instId,approval.approved_by):null,printedAt:now()};
}
export default{async fetch(req,env){
 if(req.method==="OPTIONS")return new Response(null,{headers:cors});
 const url=new URL(req.url),path=url.pathname;let body={};if(req.method!=="GET")try{body=await req.json()}catch{}
 try{
  if(path==="/"||path==="/health")return json({ok:true,service:"QuizoraHybrid API",version:17});
  await extra(env);
  if(path==="/setup/super-admin"&&req.method==="POST"){
   if(!env.SUPER_ADMIN_SETUP_KEY||body.setupKey!==env.SUPER_ADMIN_SETUP_KEY)return json({error:"Invalid setup key"},403);
   if(await env.DB.prepare("SELECT id FROM users WHERE role='super_admin'").first())return json({error:"Super admin already exists"},409);
   const uid=id();await env.DB.prepare("INSERT INTO users(id,institution_id,full_name,email,phone,password_hash,role,status,created_at) VALUES(?,NULL,?,?,?,?, 'super_admin','active',?)").bind(uid,body.fullName,body.email.toLowerCase(),body.phone||null,await passHash(body.password),now()).run();
   return json({ok:true,message:"Super admin created"})}
  if(path==="/auth/login"&&req.method==="POST"){
   const email=(body.email||"").trim().toLowerCase();
   const schoolPin=(body.schoolPin||body.schoolCode||body.pin||"").trim().toUpperCase();
   const u=await env.DB.prepare("SELECT * FROM users WHERE email=?").bind(email).first();
   if(!u||u.status!=="active"||!await passOk(body.password||"",u.password_hash))return json({error:"Invalid email or password"},401);
   if(u.institution_id){
    const i=await env.DB.prepare("SELECT * FROM institutions WHERE id=?").bind(u.institution_id).first();
    if(!i||i.status!=="active")return json({error:"Institution is not active"},403);
    if(i.subscription_expiry&&i.subscription_expiry<now())return json({error:"Subscription expired"},403);
    // --- v17: School Code check for non-super-admin, non-admin roles ---
    // Admin / Principal can login without code (they own the school), but if they DO send a code it must match.
    // Teachers / Lecturers / Students / Parents MUST send correct School Code if the school has one.
    const mustHaveCode=["teacher","lecturer","invigilator","student","candidate","parent"].includes(u.role);
    if(schoolPin && i.school_code && schoolPin!==i.school_code.toUpperCase())return json({error:"Wrong School Code / PIN for this school. Ask your School Admin for the correct code."},403);
    if(mustHaveCode && i.school_code && !schoolPin)return json({error:"Enter your School Code / PIN. Ask your School Admin."},403);
   }
   return json({ok:true,token:await makeSession(env,u.id),user:pub(u)})}
  // v17: Lookup school by code (for login page - shows school name before login)
  if(path==="/auth/school-by-code"&&req.method==="GET"){
   const code=(url.searchParams.get("code")||"").trim().toUpperCase();
   if(!code)return json({error:"Enter School Code"},400);
   const inst=await env.DB.prepare("SELECT id,name,type,school_code FROM institutions WHERE upper(school_code)=? AND status='active'").bind(code).first();
   if(!inst)return json({error:"School Code not found"},404);
   return json({ok:true,institution:{id:inst.id,name:inst.name,type:inst.type,schoolCode:inst.school_code}})}
  const user=await auth(req,env),isSuper=user?.role==="super_admin";
  if(user&&!user.institution_id&&user.role!=="super_admin"){
   let inst=await env.DB.prepare("SELECT id FROM institutions WHERE lower(email)=lower(?) ORDER BY created_at DESC").bind(user.email).first();
   if(!inst&&user.role==="institution_admin")inst=await env.DB.prepare("SELECT id FROM institutions ORDER BY created_at ASC").first();
   if(inst){await env.DB.prepare("UPDATE users SET institution_id=? WHERE id=?").bind(inst.id,user.id).run();user.institution_id=inst.id}}
  if(path==="/auth/me"){if(!user)return json({error:"Unauthorized"},401);return json({ok:true,user:pub(user)})}
  // v17: Admin sees his own School Code to share with teachers
  if(path==="/institution/me"&&req.method==="GET"){
   if(!user||!user.institution_id)return json({error:"Institution user only"},403);
   const inst=await env.DB.prepare("SELECT id,name,type,school_code,subscription_expiry,student_limit,status FROM institutions WHERE id=?").bind(user.institution_id).first();
   if(!inst)return json({error:"Institution not found"},404);
   return json({ok:true,institution:inst,schoolCode:inst.school_code})}
  if(path==="/institution/regenerate-code"&&req.method==="POST"){
   if(!user||!user.institution_id)return json({error:"Institution user only"},403);
   if(!["institution_admin","proprietor","principal"].includes(user.role))return json({error:"School Admin only"},403);
   const code=genSchoolCode();
   await env.DB.prepare("UPDATE institutions SET school_code=? WHERE id=?").bind(code,user.institution_id).run();
   await audit(env,user.institution_id,user.id,"school_code_regenerated",code);
   return json({ok:true,schoolCode:code})}
  if(path==="/announcements"&&req.method==="GET"){if(!user)return json({error:"Unauthorized"},401);
   const r=await env.DB.prepare("SELECT * FROM announcements ORDER BY created_at DESC LIMIT 20").all();return json({ok:true,announcements:r.results})}
  if(path==="/activate"&&req.method==="POST"){
   const pin=await env.DB.prepare("SELECT * FROM activation_pins WHERE pin_hash=? AND status='unused'").bind(await hash((body.pin||"").trim().toUpperCase())).first();
   if(!pin)return json({error:"Invalid or used PIN"},400);
   if(pin.activation_deadline<now())return json({error:"PIN expired"},400);
   const instId=id(),adminId=id(),expiry=new Date(Date.now()+pin.plan_years*365*864e5).toISOString();
   const limit=[500,1000,1500,2000,3000].includes(body.studentLimit)?body.studentLimit:1000;
   const schoolCode=genSchoolCode();
   await env.DB.batch([
    env.DB.prepare("INSERT INTO institutions(id,name,type,scope,email,phone,address,status,subscription_start,subscription_expiry,student_limit,created_at,school_code) VALUES(?,?,?,'institution',?,?,?,'active',?,?,?,?)").bind(instId,body.institutionName,body.type||"school",body.email.toLowerCase(),body.phone||null,body.address||null,now(),expiry,limit,now(),schoolCode),
    env.DB.prepare("INSERT INTO users(id,institution_id,full_name,email,phone,password_hash,role,status,created_at) VALUES(?,?,?,?,?,?,'institution_admin','active',?)").bind(adminId,instId,body.adminName,body.email.toLowerCase(),body.phone||null,await passHash(body.password),now()),
    env.DB.prepare("UPDATE activation_pins SET status='used',institution_id=?,used_at=? WHERE id=?").bind(instId,now(),pin.id)]);
   await audit(env,instId,adminId,"institution_activated",body.institutionName);
   return json({ok:true,institutionId:instId,subscriptionExpiry:expiry,studentLimit:limit,schoolCode})}
  if(path.startsWith("/admin/")){
   if(!isSuper)return json({error:"Super admin only"},403);
   const parts=path.split("/").filter(Boolean);
   if(path==="/admin/overview"&&req.method==="GET"){
    const one=async q=>(await env.DB.prepare(q).first()).c,soon=new Date(Date.now()+30*864e5).toISOString();
    const insts=await env.DB.prepare("SELECT i.*,(SELECT COUNT(*) FROM users u WHERE u.institution_id=i.id AND u.role IN ('student','candidate')) student_count,(SELECT COUNT(*) FROM users u WHERE u.institution_id=i.id AND u.role IN ('teacher','lecturer')) teacher_count,(SELECT COUNT(*) FROM classes c WHERE c.institution_id=i.id) class_count,(SELECT COUNT(*) FROM exams e WHERE e.institution_id=i.id) exam_count,(SELECT COUNT(*) FROM attempts a WHERE a.institution_id=i.id) attempt_count,(SELECT COALESCE(SUM(amount),0) FROM payments p WHERE p.institution_id=i.id) revenue FROM institutions i ORDER BY i.created_at DESC").all();
    const pins=await env.DB.prepare("SELECT p.id,p.plan_years,p.purpose,p.status,p.activation_deadline,p.generated_at,p.used_at,i.name institution_name FROM activation_pins p LEFT JOIN institutions i ON i.id=p.institution_id ORDER BY p.generated_at DESC").all();
    const pays=await env.DB.prepare("SELECT p.*,i.name institution_name FROM payments p LEFT JOIN institutions i ON i.id=p.institution_id ORDER BY p.created_at DESC LIMIT 50").all();
    const anns=await env.DB.prepare("SELECT * FROM announcements ORDER BY created_at DESC LIMIT 20").all();
    const logs=await env.DB.prepare("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 100").all();
    const allUsers=await env.DB.prepare("SELECT u.id,u.full_name,u.email,u.phone,u.role,u.status,u.institution_id,u.reg_no,i.name institution_name,i.type institution_type FROM users u LEFT JOIN institutions i ON i.id=u.institution_id WHERE u.role!='super_admin' ORDER BY i.name,u.role,u.full_name").all();
    return json({ok:true,stats:{institutions:await one("SELECT COUNT(*) c FROM institutions"),activeInstitutions:await one("SELECT COUNT(*) c FROM institutions WHERE status='active'"),suspendedInstitutions:await one("SELECT COUNT(*) c FROM institutions WHERE status='suspended'"),expiringSoon:(await env.DB.prepare("SELECT COUNT(*) c FROM institutions WHERE status='active' AND subscription_expiry<=?").bind(soon).first()).c,students:await one("SELECT COUNT(*) c FROM users WHERE role IN ('student','candidate')"),teachers:await one("SELECT COUNT(*) c FROM users WHERE role IN ('teacher','lecturer')"),institutionAdmins:await one("SELECT COUNT(*) c FROM users WHERE role='institution_admin'"),classes:await one("SELECT COUNT(*) c FROM classes"),exams:await one("SELECT COUNT(*) c FROM exams"),attempts:await one("SELECT COUNT(*) c FROM attempts"),revenue:(await env.DB.prepare("SELECT COALESCE(SUM(amount),0) c FROM payments").first()).c},institutions:insts.results,users:allUsers.results,pins:pins.results,payments:pays.results,announcements:anns.results,recentActivity:logs.results})}
   if(path==="/admin/pins"&&req.method==="POST"){
    const pin="QZ-"+Math.random().toString(36).slice(2,6).toUpperCase()+"-"+Math.random().toString(36).slice(2,6).toUpperCase();
    const years=[1,2,3].includes(body.planYears)?body.planYears:1,deadline=new Date(Date.now()+30*864e5).toISOString();
    await env.DB.prepare("INSERT INTO activation_pins(id,pin_hash,institution_id,plan_years,purpose,status,activation_deadline,generated_at) VALUES(?,?,NULL,?,'activation','unused',?,?)").bind(id(),await hash(pin),years,deadline,now()).run();
    await audit(env,null,user.id,"pin_generated",years+" year");return json({ok:true,pin,planYears:years,activationDeadline:deadline})}
   if(parts[1]==="pins"&&parts[3]==="revoke"&&req.method==="POST"){
    await env.DB.prepare("UPDATE activation_pins SET status='revoked' WHERE id=? AND status='unused'").bind(parts[2]).run();
    await audit(env,null,user.id,"pin_revoked",parts[2]);return json({ok:true})}
   if(path==="/admin/institutions"&&req.method==="POST"){
    if(!body.institutionName||!body.adminName||!body.email||!body.password)return json({error:"Institution, admin, email, password required"},400);
    const instId=id(),adminId=id(),years=[1,2,3].includes(body.planYears)?body.planYears:1;
    const expiry=new Date(Date.now()+years*365*864e5).toISOString(),limit=Number(body.studentLimit)||1000;
    const schoolCode=genSchoolCode();
    await env.DB.batch([
     env.DB.prepare("INSERT INTO institutions(id,name,type,scope,email,phone,address,status,subscription_start,subscription_expiry,student_limit,created_at,school_code) VALUES(?,?,?,'institution',?,?,?,'active',?,?,?,?)").bind(instId,body.institutionName,body.type||"school",body.email.toLowerCase(),body.phone||null,body.address||null,now(),expiry,limit,now(),schoolCode),
     env.DB.prepare("INSERT INTO users(id,institution_id,full_name,email,phone,password_hash,role,status,created_at) VALUES(?,?,?,?,?,?,'institution_admin','active',?)").bind(adminId,instId,body.adminName,body.email.toLowerCase(),body.phone||null,await passHash(body.password),now())]);
    await audit(env,instId,user.id,"institution_created_manually",body.institutionName);return json({ok:true,institutionId:instId,subscriptionExpiry:expiry,schoolCode})}
   if(parts[1]==="institutions"&&parts[2]&&req.method==="GET"){
    const inst=await env.DB.prepare("SELECT * FROM institutions WHERE id=?").bind(parts[2]).first();if(!inst)return json({error:"Not found"},404);
    const users=await env.DB.prepare("SELECT id,full_name,email,phone,role,status,reg_no,created_at FROM users WHERE institution_id=? ORDER BY role,full_name").bind(parts[2]).all();
    const pays=await env.DB.prepare("SELECT * FROM payments WHERE institution_id=? ORDER BY created_at DESC").bind(parts[2]).all();
    return json({ok:true,institution:inst,users:users.results,payments:pays.results})}
   if(parts[1]==="institutions"&&parts[2]&&req.method==="PATCH"){
    const inst=await env.DB.prepare("SELECT * FROM institutions WHERE id=?").bind(parts[2]).first();if(!inst)return json({error:"Not found"},404);
    let expiry=inst.subscription_expiry;
    if(body.extendYears){const base=expiry&&expiry>now()?new Date(expiry):new Date();base.setFullYear(base.getFullYear()+Number(body.extendYears));expiry=base.toISOString()}
    if(body.subscriptionExpiry)expiry=new Date(body.subscriptionExpiry).toISOString();
    await env.DB.prepare("UPDATE institutions SET status=?,student_limit=?,subscription_expiry=?,name=?,email=?,phone=? WHERE id=?").bind(body.status||inst.status,Number(body.studentLimit)||inst.student_limit,expiry,body.name||inst.name,(body.email||inst.email||"").toLowerCase(),body.phone??inst.phone,parts[2]).run();
    await audit(env,parts[2],user.id,"institution_updated",JSON.stringify(body));return json({ok:true,subscriptionExpiry:expiry})}
   if(parts[1]==="institutions"&&parts[2]&&req.method==="DELETE"){
    const x=parts[2];
    await env.DB.batch([
     env.DB.prepare("DELETE FROM uni_approval_assets WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM uni_scores WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM uni_courses WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM uni_students WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM school_reports WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM school_scores WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM school_scores2 WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM school_approvals WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM school_payments WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM school_subjects WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM school_students WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM answers WHERE attempt_id IN (SELECT id FROM attempts WHERE institution_id=?)").bind(x),
     env.DB.prepare("DELETE FROM attempts WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM questions WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM exams WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM subjects WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM classes WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM payments WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE institution_id=?)").bind(x),
     env.DB.prepare("DELETE FROM users WHERE institution_id=?").bind(x),
     env.DB.prepare("UPDATE activation_pins SET institution_id=NULL WHERE institution_id=?").bind(x),
     env.DB.prepare("DELETE FROM institutions WHERE id=?").bind(x)]);
    await audit(env,null,user.id,"institution_deleted",x);return json({ok:true})}
   if(parts[1]==="users"&&parts[3]==="reset-password"&&req.method==="POST"){
    if(!body.password||body.password.length<6)return json({error:"Password must be at least 6 characters"},400);
    await env.DB.prepare("UPDATE users SET password_hash=? WHERE id=?").bind(await passHash(body.password),parts[2]).run();
    await env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(parts[2]).run();
    await audit(env,null,user.id,"password_reset",parts[2]);return json({ok:true})}
   if(parts[1]==="users"&&parts[3]==="status"&&req.method==="POST"){
    await env.DB.prepare("UPDATE users SET status=? WHERE id=? AND role!='super_admin'").bind(body.status,parts[2]).run();return json({ok:true})}
   if(parts[1]==="switch"&&parts[2]&&req.method==="POST"){
    const target=await env.DB.prepare("SELECT * FROM users WHERE id=?").bind(parts[2]).first();
    if(!target||target.role==="super_admin")return json({error:"Cannot switch to this user"},400);
    if(!target.institution_id){
     let inst=await env.DB.prepare("SELECT id FROM institutions WHERE lower(email)=lower(?) ORDER BY created_at DESC").bind(target.email).first();
     if(!inst&&target.role==="institution_admin")inst=await env.DB.prepare("SELECT id FROM institutions ORDER BY created_at ASC").first();
     if(inst){await env.DB.prepare("UPDATE users SET institution_id=? WHERE id=?").bind(inst.id,target.id).run();target.institution_id=inst.id}}
    await audit(env,target.institution_id,user.id,"admin_view_as",target.email+" ("+target.role+")");
    return json({ok:true,token:await makeSession(env,target.id),user:pub(target)})}
   if(path==="/admin/payments"&&req.method==="POST"){
    if(!body.institutionId||!Number(body.amount))return json({error:"Institution and amount required"},400);
    await env.DB.prepare("INSERT INTO payments(id,institution_id,amount,method,reference,note,created_at) VALUES(?,?,?,?,?,?,?)").bind(id(),body.institutionId,Number(body.amount),body.method||"transfer",body.reference||null,body.note||null,now()).run();
    await audit(env,body.institutionId,user.id,"payment_recorded",String(body.amount));return json({ok:true})}
   if(path==="/admin/announcements"&&req.method==="POST"){
    if(!body.title||!body.message)return json({error:"Title and message required"},400);
    await env.DB.prepare("INSERT INTO announcements(id,title,message,created_by,created_at) VALUES(?,?,?,?,?)").bind(id(),body.title,body.message,user.id,now()).run();
    await audit(env,null,user.id,"announcement_sent",body.title);return json({ok:true})}
   return json({error:"Admin route not found"},404)}
  const instId=user?.institution_id;
  const managers=["institution_admin","proprietor","principal","provost","vc","super_admin"];
  const academic=["dean","hod","exam_officer"];
  const canManageUsers=user&&[...managers,...academic].includes(user.role);
  const canApprove=user&&[...managers,...academic].includes(user.role);
  const isStaff=user&&[...managers,...academic,"teacher","lecturer","invigilator"].includes(user.role);
  const isLecturer=user&&[...managers,...academic,"lecturer","teacher"].includes(user.role);
  const isLearner=user&&["student","candidate","parent"].includes(user.role);
  const CLASS_ORDER=["Nursery 1","Nursery 2","Nursery 3","Primary 1","Primary 2","Primary 3","Primary 4","Primary 5","Primary 6","JSS 1","JSS 2","JSS 3","SSS 1","SSS 2","SSS 3"];
  const nextClass=c=>{const i=CLASS_ORDER.indexOf(c);return i>=0&&i<CLASS_ORDER.length-1?CLASS_ORDER[i+1]:c};
  if(path==="/dashboard"&&req.method==="GET"){if(!user||!instId)return json({error:"Institution user only. Role: "+(user?.role||"none")},403);
   const c=async q=>(await env.DB.prepare(q).bind(instId).first()).c;
   const inst=await env.DB.prepare("SELECT name,type,student_limit,subscription_expiry,school_code FROM institutions WHERE id=?").bind(instId).first();
   if(!inst)return json({error:"Institution not found for this user"},404);
   return json({ok:true,institution:inst,user:pub(user),stats:{students:await c("SELECT COUNT(*) c FROM users WHERE institution_id=? AND role IN ('student','candidate')"),uniStudents:await c("SELECT COUNT(*) c FROM uni_students WHERE institution_id=?"),schoolStudents:await c("SELECT COUNT(*) c FROM school_students WHERE institution_id=?"),teachers:await c("SELECT COUNT(*) c FROM users WHERE institution_id=? AND role IN ('teacher','lecturer')"),classes:await c("SELECT COUNT(*) c FROM classes WHERE institution_id=?"),subjects:await c("SELECT COUNT(*) c FROM subjects WHERE institution_id=?"),exams:await c("SELECT COUNT(*) c FROM exams WHERE institution_id=?")}})}
  if(path==="/users"&&req.method==="GET"){if(!canManageUsers||!instId)return json({error:"Admin only. Role: "+(user?.role||"none")},403);
   const r=await env.DB.prepare("SELECT id,full_name,email,phone,role,status,reg_no,created_at FROM users WHERE institution_id=? ORDER BY role,full_name").bind(instId).all();return json({ok:true,users:r.results})}
  if(path==="/users"&&req.method==="POST"){if(!canManageUsers||!instId)return json({error:"Admin only. Role: "+(user?.role||"none")},403);
   const roles=["institution_admin","proprietor","principal","provost","vc","dean","hod","exam_officer","teacher","lecturer","invigilator","student","candidate","parent"];
   if(!roles.includes(body.role))return json({error:"Invalid role: "+body.role},400);
   if(!body.fullName||!body.email||!body.password||body.password.length<6)return json({error:"Name, email, password 6+ required"},400);
   const regNo=(body.regNo||body.reg_no||"").trim().toUpperCase();
   if((body.role==="student"||body.role==="candidate")&&body.requireRegNo&&!regNo)return json({error:"Enter student Registration Number"},400);
   if(body.role==="parent"&&!regNo)return json({error:"For Parent, enter Child Registration Number in Reg No field"},400);
   const uid=id(),email=body.email.trim().toLowerCase();
   try{await env.DB.prepare("INSERT INTO users(id,institution_id,full_name,email,phone,password_hash,role,status,created_at,reg_no) VALUES(?,?,?,?,?,?,?,'active',?,?)").bind(uid,instId,body.fullName.trim(),email,body.phone||null,await passHash(body.password),body.role,now(),regNo||null).run()}catch{return json({error:"Email already exists"},409)}
   let linkedStudent=null;
   if(regNo&&(body.role==="student"||body.role==="candidate")){
    const cls=(body.className||body.department||"").trim();
    if(body.section==="school"||body.className){
     await env.DB.prepare("INSERT INTO school_students(id,institution_id,full_name,reg_no,class_name,created_by,created_at,user_id,email) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(institution_id,reg_no) DO UPDATE SET user_id=excluded.user_id,email=excluded.email,full_name=excluded.full_name,class_name=excluded.class_name").bind(id(),instId,body.fullName.trim(),regNo,cls,user.id,now(),uid,email).run();
     linkedStudent=await env.DB.prepare("SELECT * FROM school_students WHERE institution_id=? AND reg_no=?").bind(instId,regNo).first();
    }else{
     await env.DB.prepare("INSERT INTO uni_students(id,institution_id,full_name,reg_no,department,level,created_by,created_at,user_id,email) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(institution_id,reg_no) DO UPDATE SET user_id=excluded.user_id,email=excluded.email,full_name=excluded.full_name,department=CASE WHEN excluded.department='' THEN uni_students.department ELSE excluded.department END,level=CASE WHEN excluded.level='' THEN uni_students.level ELSE excluded.level END").bind(id(),instId,body.fullName.trim(),regNo,(body.department||"").trim(),String(body.level||"").trim(),user.id,now(),uid,email).run();
     linkedStudent=await env.DB.prepare("SELECT * FROM uni_students WHERE institution_id=? AND reg_no=?").bind(instId,regNo).first();
    }
   }
   return json({ok:true,id:uid,regNo,linkedStudent})}
  if(path==="/classes"&&req.method==="GET"){const r=await env.DB.prepare("SELECT * FROM classes WHERE institution_id=? ORDER BY name").bind(instId).all();return json({ok:true,classes:r.results})}
  if(path==="/classes"&&req.method==="POST"){if(!canManageUsers||!instId)return json({error:"Admin only"},403);const cid=id();await env.DB.prepare("INSERT INTO classes(id,institution_id,name,created_at) VALUES(?,?,?,?)").bind(cid,instId,body.name,now()).run();return json({ok:true,id:cid})}
  if(path==="/subjects"&&req.method==="GET"){const r=await env.DB.prepare("SELECT * FROM subjects WHERE institution_id=? ORDER BY name").bind(instId).all();return json({ok:true,subjects:r.results})}
  if(path==="/subjects"&&req.method==="POST"){if(!canManageUsers||!instId)return json({error:"Admin only"},403);const sid=id();await env.DB.prepare("INSERT INTO subjects(id,institution_id,name,created_at) VALUES(?,?,?,?)").bind(sid,instId,body.name,now()).run();return json({ok:true,id:sid})}
  if(path==="/student/me"&&req.method==="GET"){if(!isLearner||!instId)return json({error:"Student only"},403);
   const uni=await findMyStudent(env,user,"uni_students");
   const school=await findMyStudent(env,user,"school_students");
   let uniData=null,schoolData=null;
   if(uni)uniData=await transcriptData(env,instId,uni);
   if(school){const last=await env.DB.prepare("SELECT term,session,result_type FROM school_scores2 WHERE institution_id=? AND student_id=? ORDER BY created_at DESC LIMIT 1").bind(instId,school.id).first();if(last)schoolData=await schoolReportData(env,instId,school,last.term,last.session,last.result_type)}
   if(!uni&&!school)return json({error:"Your login is not linked to a student record. Ask Admin to create your login with your Registration Number: "+(user.reg_no||"not set")},404);
   return json({ok:true,user:pub(user),student:uni,schoolStudent:school,fees:uni?uniData.fees:(school?feeInfo(school):null),institution:uniData?.institution,semesters:uniData?.semesters||[],cgpa:uniData?.cgpa||0,degreeClass:uniData?.degreeClass||"",canPrintTranscript:uni?uniData.fees.cleared:false,schoolReport:schoolData,schoolCanPrint:schoolData?feeInfo(school).cleared:false})}
  if(path==="/student/transcript"&&req.method==="GET"){if(!isLearner||!instId)return json({error:"Student only"},403);
   const st=await findMyStudent(env,user,"uni_students");if(!st)return json({error:"University student record not linked"},404);
   const fees=feeInfo(st);
   if(!fees.cleared)return json({error:`Clear your fees before printing transcript. Fee ₦${fees.feeAmount.toLocaleString()}, Paid ₦${fees.amountPaid.toLocaleString()}, Balance ₦${fees.balance.toLocaleString()}`,fees,canPrintTranscript:false},403);
   const data=await transcriptData(env,instId,st);data.canPrintTranscript=true;return json(data)}
  if(path==="/student/report"&&req.method==="GET"){if(!isLearner||!instId)return json({error:"Student only"},403);
   const st=await findMyStudent(env,user,"school_students");if(!st)return json({error:"School student record not linked"},404);
   const term=url.searchParams.get("term")||"First Term",session=url.searchParams.get("session")||"2025/2026",resultType=url.searchParams.get("resultType")||"Full Term";
   const fees=feeInfo(st);
   if(!fees.cleared)return json({error:`Clear your fees before printing report card. Balance ₦${fees.balance.toLocaleString()}`,fees,canPrintReport:false},403);
   const data=await schoolReportData(env,instId,st,term,session,resultType);
   if(data.approval.status!=="approved")return json({error:"Report card is waiting for Principal approval. Status: "+data.approval.status,approval:data.approval,canPrintReport:false},403);
   data.canPrintReport=true;return json(data)}
  if(path==="/school/students"&&req.method==="GET"){if(!isStaff||!instId)return json({error:"Staff only"},403);
   const r=await env.DB.prepare("SELECT * FROM school_students WHERE institution_id=? ORDER BY class_name,reg_no").bind(instId).all();
   return json({ok:true,students:r.results.map(s=>({...s,...feeInfo(s),fees:feeInfo(s)}))})}
  if(path==="/school/students"&&req.method==="POST"){if(!isLecturer||!instId)return json({error:"Teacher only"},403);
   const list=Array.isArray(body.students)?body.students:[body];let saved=0,skipped=0;
   for(const s of list){const name=(s.fullName||s.full_name||"").trim(),reg=(s.regNo||s.reg_no||"").trim().toUpperCase(),cls=(s.className||s.class_name||"").trim();
    if(!name||!reg||!cls){skipped++;continue}
    await env.DB.prepare("INSERT INTO school_students(id,institution_id,full_name,reg_no,class_name,gender,created_by,created_at,email,fee_amount,amount_paid,clearance_status,fee_session) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(institution_id,reg_no) DO UPDATE SET full_name=excluded.full_name,class_name=excluded.class_name,gender=excluded.gender,email=COALESCE(excluded.email,school_students.email)").bind(id(),instId,name,reg,cls,(s.gender||"").trim(),user.id,now(),(s.email||"").trim().toLowerCase()||null,Number(s.feeAmount||s.fee_amount||0),Number(s.amountPaid||s.amount_paid||0),s.clearanceStatus||s.clearance_status||"not_cleared",s.feeSession||s.fee_session||null).run();saved++}
   return json({ok:true,saved,skipped})}
  if(path.startsWith("/school/students/")&&path.endsWith("/fees")&&req.method==="POST"){
   if(!canApprove||!instId)return json({error:"Admin, HOD, Dean or Exam Officer only"},403);
   const studentId=path.split("/").filter(Boolean)[2];
   const st=await env.DB.prepare("SELECT * FROM school_students WHERE id=? AND institution_id=?").bind(studentId,instId).first();
   if(!st)return json({error:"Student not found"},404);
   const fee=body.feeAmount===""||body.feeAmount==null?Number(st.fee_amount||0):Number(body.feeAmount);
   const paid=body.amountPaid===""||body.amountPaid==null?Number(st.amount_paid||0):Number(body.amountPaid);
   if(isNaN(fee)||isNaN(paid)||fee<0||paid<0)return json({error:"Enter valid Fee Amount and Amount Paid"},400);
   let status=body.clearanceStatus||body.clearance_status||"";
   if(!["cleared","not_cleared"].includes(status))status=(fee>0&&paid>=fee)?"cleared":"not_cleared";
   await env.DB.prepare("UPDATE school_students SET fee_amount=?,amount_paid=?,clearance_status=?,fee_session=?,fee_note=? WHERE id=?").bind(fee,paid,status,body.feeSession||st.fee_session||null,body.feeNote||st.fee_note||null,studentId).run();
   const updated=await env.DB.prepare("SELECT * FROM school_students WHERE id=?").bind(studentId).first();
   await audit(env,instId,user.id,"school_fees_updated",`${st.reg_no} fee=${fee} paid=${paid} status=${status}`);
   return json({ok:true,student:updated,fees:feeInfo(updated)})}
  if(path==="/school/subjects"&&req.method==="GET"){if(!isStaff||!instId)return json({error:"Staff only"},403);
   const r=await env.DB.prepare("SELECT * FROM school_subjects WHERE institution_id=? ORDER BY class_name,name").bind(instId).all();return json({ok:true,subjects:r.results})}
  if(path==="/school/subjects"&&req.method==="POST"){if(!isLecturer||!instId)return json({error:"Teacher only"},403);
   if(!body.name||!body.className)return json({error:"Subject name and class required"},400);
   await env.DB.prepare("INSERT INTO school_subjects(id,institution_id,name,class_name,created_at) VALUES(?,?,?,?,?) ON CONFLICT(institution_id,name,class_name) DO NOTHING").bind(id(),instId,body.name.trim(),body.className.trim(),now()).run();
   return json({ok:true})}
  if(path==="/school/scores"&&req.method==="POST"){if(!isLecturer||!instId)return json({error:"Teacher only"},403);
   const term=body.term||"First Term",session=body.session||"2025/2026",resultType=body.resultType||"Full Term";
   const list=Array.isArray(body.scores)?body.scores:[body];let saved=0;
   for(const s of list){
    let ca1=Number(s.ca1||0),ca2=Number(s.ca2||0),ca3=Number(s.ca3||0),asg=Number(s.assignment||0),ex=Number(s.exam||0);
    if(!s.studentId||!s.subjectId)continue;
    if(ca1<0||ca1>10||ca2<0||ca2>10||ca3<0||ca3>10||asg<0||asg>10||ex<0||ex>60)continue;
    let maxScore=100,total=0;
    if(resultType==="Mid Term"){ex=0;
     const inc=s.included||{ca1:true,ca2:true,ca3:true,assignment:true};
     if(!inc.ca1)ca1=0;if(!inc.ca2)ca2=0;if(!inc.ca3)ca3=0;if(!inc.assignment)asg=0;
     maxScore=(inc.ca1?10:0)+(inc.ca2?10:0)+(inc.ca3?10:0)+(inc.assignment?10:0);
     if(maxScore<=0)continue;
     total=Math.round((ca1+ca2+ca3+asg)*100)/100;
    }else{total=Math.round((ca1+ca2+ca3+asg+ex)*100)/100}
    const percentage=Math.round(total/maxScore*100*100)/100,[g,remark]=schoolGrade(percentage);
    await env.DB.prepare("INSERT INTO school_scores2(id,institution_id,student_id,subject_id,term,session,result_type,ca1,ca2,ca3,assignment,exam,total,max_score,percentage,grade,remark,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(student_id,subject_id,term,session,result_type) DO UPDATE SET ca1=excluded.ca1,ca2=excluded.ca2,ca3=excluded.ca3,assignment=excluded.assignment,exam=excluded.exam,total=excluded.total,max_score=excluded.max_score,percentage=excluded.percentage,grade=excluded.grade,remark=excluded.remark,updated_at=excluded.updated_at").bind(id(),instId,s.studentId,s.subjectId,term,session,resultType,ca1,ca2,ca3,asg,ex,total,maxScore,percentage,g,remark,user.id,now(),now()).run();saved++}
   return json({ok:true,saved})}
  if(path==="/school/results"&&req.method==="GET"){if(!isStaff||!instId)return json({error:"Staff only"},403);
   const cls=url.searchParams.get("class")||"",term=url.searchParams.get("term")||"First Term",session=url.searchParams.get("session")||"2025/2026",resultType=url.searchParams.get("resultType")||"Full Term";
   if(!cls)return json({error:"Choose class"},400);
   const students=(await env.DB.prepare("SELECT * FROM school_students WHERE institution_id=? AND class_name=? ORDER BY reg_no").bind(instId,cls).all()).results;
   const subjects=(await env.DB.prepare("SELECT * FROM school_subjects WHERE institution_id=? AND class_name=? ORDER BY name").bind(instId,cls).all()).results;
   const rows=(await env.DB.prepare("SELECT sc.* FROM school_scores2 sc JOIN school_students s ON s.id=sc.student_id WHERE sc.institution_id=? AND s.class_name=? AND sc.term=? AND sc.session=? AND sc.result_type=?").bind(instId,cls,term,session,resultType).all()).results;
   const subjectAverages=subjects.map(sub=>{const mine=rows.filter(x=>x.subject_id===sub.id);return{subjectId:sub.id,name:sub.name,average:mine.length?Math.round(mine.reduce((a,x)=>a+Number(x.percentage),0)/mine.length*100)/100:0,count:mine.length}});
   const out=students.map(st=>{const mine=rows.filter(x=>x.student_id===st.id);
    const total=mine.reduce((a,x)=>a+Number(x.total),0),maxTotal=mine.reduce((a,x)=>a+Number(x.max_score||100),0),percentage=mine.length?Math.round(mine.reduce((a,x)=>a+Number(x.percentage),0)/mine.length*100)/100:0;
    const scores=subjects.map(sub=>{const r=mine.find(x=>x.subject_id===sub.id);return{sub:subjectAverages.find(x=>x.subjectId===sub.id),row:r,subjectPosition:r?rankOf(rows.filter(x=>x.subject_id===sub.id),"percentage",st.id):null}});
    return{...st,...feeInfo(st),fees:feeInfo(st),scores:mine,detailedScores:scores,total:Math.round(total*100)/100,maxTotal,percentage,subjectCount:mine.length}});
   const totals=out.map(o=>({id:o.id,average:o.percentage}));
   out.forEach(o=>o.classPosition=rankOf(totals,"average",o.id));
   const classAverage=out.length?Math.round(out.reduce((a,x)=>a+x.percentage,0)/out.length*100)/100:0;
   const approval=await env.DB.prepare("SELECT * FROM school_approvals WHERE institution_id=? AND class_name=? AND term=? AND session=? AND result_type=?").bind(instId,cls,term,session,resultType).first();
   return json({ok:true,class:cls,term,session,resultType,students:out,subjects:subjectAverages,classAverage,classSize:students.length,approval:approval||{status:"draft"}})}
  if(path==="/school/approvals"&&req.method==="GET"){if(!isStaff||!instId)return json({error:"Staff only"},403);
   const r=await env.DB.prepare("SELECT a.*,su.full_name submitted_by_name,au.full_name approved_by_name FROM school_approvals a LEFT JOIN users su ON su.id=a.submitted_by LEFT JOIN users au ON au.id=a.approved_by WHERE a.institution_id=? ORDER BY a.submitted_at DESC").bind(instId).all();return json({ok:true,approvals:r.results})}
  if(path==="/school/approvals/submit"&&req.method==="POST"){if(!isLecturer||!instId)return json({error:"Teacher only"},403);
   const cls=body.className||"",term=body.term||"First Term",session=body.session||"2025/2026",resultType=body.resultType||"Full Term";
   if(!cls)return json({error:"Choose class"},400);
   const cnt=await env.DB.prepare("SELECT COUNT(*) c FROM school_scores2 sc JOIN school_students s ON s.id=sc.student_id WHERE sc.institution_id=? AND s.class_name=? AND sc.term=? AND sc.session=? AND sc.result_type=?").bind(instId,cls,term,session,resultType).first();
   if(!cnt.c)return json({error:"Enter scores before forwarding to Principal"},400);
   const sig=await env.DB.prepare("SELECT id FROM uni_approval_assets WHERE institution_id=? AND user_id=? AND kind='signature'").bind(instId,user.id).first();
   await env.DB.prepare("INSERT INTO school_approvals(id,institution_id,class_name,term,session,result_type,status,submitted_by,submitted_at,note) VALUES(?,?,?,?,?,?, 'pending',?,?,?) ON CONFLICT(institution_id,class_name,term,session,result_type) DO UPDATE SET status='pending',submitted_by=excluded.submitted_by,submitted_at=excluded.submitted_at,note=excluded.note,approved_by=NULL,approved_at=NULL").bind(id(),instId,cls,term,session,resultType,user.id,now(),body.note||"").run();
   await audit(env,instId,user.id,"school_result_forwarded",cls+" "+term+" "+resultType);
   return json({ok:true,status:"pending",hasSignature:!!sig})}
  if(path.startsWith("/school/approvals/")&&req.method==="POST"){
   if(!canApprove||!instId)return json({error:"Principal, Admin or HOD only"},403);
   const parts=path.split("/").filter(Boolean),approvalId=parts[2],action=parts[3];
   const ap=await env.DB.prepare("SELECT * FROM school_approvals WHERE id=? AND institution_id=?").bind(approvalId,instId).first();
   if(!ap)return json({error:"Approval not found"},404);
   if(ap.status!=="pending")return json({error:"Not pending. Current: "+ap.status},400);
   if(!["approve","reject"].includes(action))return json({error:"Unknown action"},404);
   const st=action==="approve"?"approved":"rejected";
   await env.DB.prepare("UPDATE school_approvals SET status=?,approved_by=?,approved_at=?,note=? WHERE id=?").bind(st,user.id,now(),body.note||ap.note,approvalId).run();
   await audit(env,instId,user.id,"school_result_"+st,ap.class_name+" "+ap.term+" "+ap.result_type);
   const assets=(await env.DB.prepare("SELECT kind FROM uni_approval_assets WHERE institution_id=? AND user_id=?").bind(instId,user.id).all()).results.map(x=>x.kind);
   return json({ok:true,status:st,hasSignature:assets.includes("signature"),hasSeal:assets.includes("seal")})}
  if(path.startsWith("/school/report/")&&req.method==="GET"){
   const studentId=path.split("/").filter(Boolean)[2];
   const st=await env.DB.prepare("SELECT * FROM school_students WHERE id=? AND institution_id=?").bind(studentId,instId).first();
   if(!st)return json({error:"Student not found"},404);
   const term=url.searchParams.get("term")||"First Term",session=url.searchParams.get("session")||"2025/2026",resultType=url.searchParams.get("resultType")||"Full Term";
   if(isLearner){const mine=await findMyStudent(env,user,"school_students");if(!mine||mine.id!==st.id)return json({error:"You can only print your own report card"},403);
    const fees=feeInfo(st);if(!fees.cleared)return json({error:`Clear your fees before printing report card. Balance ₦${fees.balance.toLocaleString()}`,fees,canPrintReport:false},403);}
   else if(!isStaff)return json({error:"Staff or student only"},403);
   const data=await schoolReportData(env,instId,st,term,session,resultType);data.canPrintReport=isStaff||data.fees.cleared;return json(data)}
  if(path.startsWith("/school/report/")&&path.endsWith("/comment")&&req.method==="POST"){
   if(!canApprove||!instId)return json({error:"Admin, HOD, Dean or Exam Officer only"},403);
   const studentId=path.split("/").filter(Boolean)[2];
   const st=await env.DB.prepare("SELECT * FROM school_students WHERE id=? AND institution_id=?").bind(studentId,instId).first();if(!st)return json({error:"Student not found"},404);
   const term=body.term||"First Term",session=body.session||"2025/2026";
   const behaviour=typeof body.behaviour==="string"?body.behaviour:JSON.stringify(body.behaviour||{});
   const promoted=["Promoted","Repeat","Conditional Promotion","Not Yet Decided"].includes(body.promoted)?body.promoted:(term==="Third Term"?"Not Yet Decided":"");
   await env.DB.prepare("INSERT INTO school_reports(id,institution_id,student_id,term,session,days_open,days_present,teacher_comment,head_comment,behaviour,created_by,updated_at,closed_date,resumption_date,promoted) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(student_id,term,session) DO UPDATE SET days_open=excluded.days_open,days_present=excluded.days_present,teacher_comment=excluded.teacher_comment,head_comment=excluded.head_comment,behaviour=excluded.behaviour,updated_at=excluded.updated_at,closed_date=excluded.closed_date,resumption_date=excluded.resumption_date,promoted=excluded.promoted").bind(id(),instId,st.id,term,session,Number(body.daysOpen||0),Number(body.daysPresent||0),body.teacherComment||"",body.headComment||"",behaviour,user.id,now(),body.closedDate||"",body.resumptionDate||"",promoted).run();
   await audit(env,instId,user.id,"school_report_comment",st.reg_no+" "+term);return json({ok:true})}
  if(path==="/school/promote"&&req.method==="POST"){if(!canApprove||!instId)return json({error:"Admin, HOD, Dean or Exam Officer only"},403);
   const from=body.fromClass||"",to=body.toClass||nextClass(from);
   if(!from)return json({error:"Choose class to promote"},400);
   const r=await env.DB.prepare("SELECT * FROM school_students WHERE institution_id=? AND class_name=?").bind(instId,from).all();
   for(const s of r.results)await env.DB.prepare("UPDATE school_students SET class_name=? WHERE id=?").bind(to,s.id).run();
   await audit(env,instId,user.id,"school_promoted",from+" -> "+to+" ("+r.results.length+")");
   return json({ok:true,promoted:r.results.length,fromClass:from,toClass:to})}
  if(path==="/school/payments"&&req.method==="POST"){if(!canApprove||!instId)return json({error:"Admin/HOD only"},403);
   const st=await env.DB.prepare("SELECT * FROM school_students WHERE id=? AND institution_id=?").bind(body.studentId,instId).first();
   if(!st)return json({error:"Student not found"},404);
   const amt=Number(body.amount||0);if(!amt||amt<=0)return json({error:"Enter amount"},400);
   const pid=id();await env.DB.prepare("INSERT INTO school_payments(id,institution_id,student_id,amount,method,reference,note,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)").bind(pid,instId,st.id,amt,body.method||"cash",body.reference||"",body.note||"",user.id,now()).run();
   const newPaid=Number(st.amount_paid||0)+amt;let status=(Number(st.fee_amount||0)>0&&newPaid>=Number(st.fee_amount||0))?"cleared":st.clearance_status;
   await env.DB.prepare("UPDATE school_students SET amount_paid=?,clearance_status=? WHERE id=?").bind(newPaid,status,st.id).run();
   await audit(env,instId,user.id,"school_payment_recorded",st.reg_no+" ₦"+amt);
   return json({ok:true,paymentId:pid,receipt:{id:pid,student:st,amount:amt,method:body.method||"cash",reference:body.reference||"",note:body.note||"",totalPaid:newPaid,balance:Math.max(0,Number(st.fee_amount||0)-newPaid),date:now()}})}
  if(path==="/school/payments"&&req.method==="GET"){if(!isStaff||!instId)return json({error:"Staff only"},403);
   const sid=url.searchParams.get("studentId")||"";const q=sid?"SELECT p.*,s.full_name,s.reg_no,s.class_name FROM school_payments p JOIN school_students s ON s.id=p.student_id WHERE p.institution_id=? AND p.student_id=? ORDER BY p.created_at DESC":"SELECT p.*,s.full_name,s.reg_no,s.class_name FROM school_payments p JOIN school_students s ON s.id=p.student_id WHERE p.institution_id=? ORDER BY p.created_at DESC LIMIT 100";
   const r=sid?await env.DB.prepare(q).bind(instId,sid).all():await env.DB.prepare(q).bind(instId).all();return json({ok:true,payments:r.results})}
  if(path.startsWith("/school/receipt/")&&req.method==="GET"){
   const pid=path.split("/").filter(Boolean)[2];
   const p=await env.DB.prepare("SELECT p.*,s.full_name,s.reg_no,s.class_name,s.fee_amount,s.amount_paid FROM school_payments p JOIN school_students s ON s.id=p.student_id WHERE p.id=? AND p.institution_id=?").bind(pid,instId).first();
   if(!p)return json({error:"Receipt not found"},404);
   if(isLearner){const mine=await findMyStudent(env,user,"school_students");if(!mine||mine.id!==p.student_id)return json({error:"Not your receipt"},403)}
   else if(!isStaff)return json({error:"Staff or parent only"},403);
   const inst=await env.DB.prepare("SELECT name FROM institutions WHERE id=?").bind(instId).first();
   return json({ok:true,receipt:{...p,institution:inst,balance:Math.max(0,Number(p.fee_amount||0)-Number(p.amount_paid||0))}})}
  if(path==="/uni/approval-asset"&&req.method==="GET"){if(!isStaff||!instId)return json({error:"Staff only"},403);
   const r=await env.DB.prepare("SELECT kind,data_url,updated_at FROM uni_approval_assets WHERE institution_id=? AND user_id=?").bind(instId,user.id).all();
   return json({ok:true,assets:r.results})}
  if(path==="/uni/approval-asset"&&req.method==="POST"){if(!isStaff||!instId)return json({error:"Staff only"},403);
   if(!["signature","seal","school_logo"].includes(body.kind))return json({error:"Kind must be signature, seal or school_logo"},400);
   if(body.kind==="seal"&&!canApprove)return json({error:"Only HOD/Dean/Exam Officer/Admin can upload seal"},403);
   if(body.kind==="school_logo"&&!canApprove)return json({error:"Only Admin/HOD can upload school logo"},403);
   if(!body.dataUrl||!body.dataUrl.startsWith("data:"))return json({error:"Upload an image file"},400);
   if(body.dataUrl.length>900000)return json({error:"Image too large. Crop it smaller, under 600KB"},400);
   await env.DB.prepare("INSERT INTO uni_approval_assets(id,institution_id,user_id,kind,data_url,created_at,updated_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(institution_id,user_id,kind) DO UPDATE SET data_url=excluded.data_url,updated_at=excluded.updated_at").bind(id(),instId,user.id,body.kind,body.dataUrl,now(),now()).run();
   await audit(env,instId,user.id,"approval_asset_uploaded",body.kind);
   return json({ok:true,kind:body.kind})}
  if(path==="/uni/approval-asset"&&req.method==="DELETE"){if(!isStaff||!instId)return json({error:"Staff only"},403);
   await env.DB.prepare("DELETE FROM uni_approval_assets WHERE institution_id=? AND user_id=? AND kind=?").bind(instId,user.id,body.kind).run();
   return json({ok:true})}
  if(path==="/uni/students"&&req.method==="GET"){if(!isStaff||!instId)return json({error:"Staff only"},403);
   const r=await env.DB.prepare("SELECT * FROM uni_students WHERE institution_id=? ORDER BY reg_no").bind(instId).all();
   return json({ok:true,students:r.results.map(s=>({...s,...feeInfo(s)}))})}
  if(path==="/uni/students"&&req.method==="POST"){if(!isLecturer||!instId)return json({error:"Lecturer only"},403);
   const list=Array.isArray(body.students)?body.students:[body];let saved=0,skipped=0;
   for(const s of list){const name=(s.fullName||s.full_name||"").trim(),reg=(s.regNo||s.reg_no||"").trim().toUpperCase();
    if(!name||!reg){skipped++;continue}
    await env.DB.prepare("INSERT INTO uni_students(id,institution_id,full_name,reg_no,department,level,created_by,created_at,email,fee_amount,amount_paid,clearance_status,fee_session) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(institution_id,reg_no) DO UPDATE SET full_name=excluded.full_name,department=excluded.department,level=excluded.level,email=COALESCE(excluded.email,uni_students.email)").bind(id(),instId,name,reg,(s.department||"").trim(),String(s.level||"").trim(),user.id,now(),(s.email||"").trim().toLowerCase()||null,Number(s.feeAmount||s.fee_amount||0),Number(s.amountPaid||s.amount_paid||0),s.clearanceStatus||s.clearance_status||"not_cleared",s.feeSession||s.fee_session||null).run();saved++}
   return json({ok:true,saved,skipped})}
  if(path.startsWith("/uni/students/")&&path.endsWith("/fees")&&req.method==="POST"){
   if(!canApprove||!instId)return json({error:"Admin, HOD, Dean or Exam Officer only"},403);
   const studentId=path.split("/").filter(Boolean)[2];
   const st=await env.DB.prepare("SELECT * FROM uni_students WHERE id=? AND institution_id=?").bind(studentId,instId).first();
   if(!st)return json({error:"Student not found"},404);
   const fee=body.feeAmount===""||body.feeAmount==null?Number(st.fee_amount||0):Number(body.feeAmount);
   const paid=body.amountPaid===""||body.amountPaid==null?Number(st.amount_paid||0):Number(body.amountPaid);
   if(isNaN(fee)||isNaN(paid)||fee<0||paid<0)return json({error:"Enter valid Fee Amount and Amount Paid"},400);
   let status=body.clearanceStatus||body.clearance_status||"";
   if(!["cleared","not_cleared"].includes(status))status=(fee>0&&paid>=fee)?"cleared":"not_cleared";
   await env.DB.prepare("UPDATE uni_students SET fee_amount=?,amount_paid=?,clearance_status=?,fee_session=?,fee_note=? WHERE id=?").bind(fee,paid,status,body.feeSession||st.fee_session||null,body.feeNote||st.fee_note||null,studentId).run();
   const updated=await env.DB.prepare("SELECT * FROM uni_students WHERE id=?").bind(studentId).first();
   await audit(env,instId,user.id,"student_fees_updated",`${st.reg_no} fee=${fee} paid=${paid} status=${status}`);
   return json({ok:true,student:updated,fees:feeInfo(updated)})}
  if(path==="/uni/courses"&&req.method==="GET"){if(!isStaff||!instId)return json({error:"Staff only"},403);
   const r=await env.DB.prepare("SELECT c.*,(SELECT COUNT(*) FROM uni_scores s WHERE s.course_id=c.id) score_count,au.full_name approved_by_name,su.full_name submitted_by_name FROM uni_courses c LEFT JOIN users au ON au.id=c.approved_by LEFT JOIN users su ON su.id=c.submitted_by WHERE c.institution_id=? ORDER BY c.session DESC,c.semester,c.code").bind(instId).all();return json({ok:true,courses:r.results})}
  if(path==="/uni/courses"&&req.method==="POST"){if(!isLecturer||!instId)return json({error:"Lecturer only"},403);
   if(!body.code||!body.creditUnits)return json({error:"Course code and credit units required"},400);
   const cid=id();
   await env.DB.prepare("INSERT INTO uni_courses(id,institution_id,code,title,credit_units,semester,session,level,department,lecturer_id,created_at,approval_status) VALUES(?,?,?,?,?,?,?,?,?,?,?,'draft') ON CONFLICT(institution_id,code,session,semester) DO UPDATE SET title=excluded.title,credit_units=excluded.credit_units,level=excluded.level,department=excluded.department").bind(cid,instId,body.code.trim().toUpperCase(),(body.title||"").trim(),Number(body.creditUnits),body.semester||"First",body.session||"2025/2026",String(body.level||""),(body.department||"").trim(),user.id,now()).run();
   const c=await env.DB.prepare("SELECT * FROM uni_courses WHERE institution_id=? AND code=? AND session=? AND semester=?").bind(instId,body.code.trim().toUpperCase(),body.session||"2025/2026",body.semester||"First").first();
   return json({ok:true,course:c})}
  if(path.startsWith("/uni/courses/")&&req.method==="POST"){
   const p=path.split("/").filter(Boolean),courseId=p[2],action=p[3];
   const course=await env.DB.prepare("SELECT * FROM uni_courses WHERE id=? AND institution_id=?").bind(courseId,instId).first();
   if(!course)return json({error:"Course not found"},404);
   if(action==="submit"){
    if(!isLecturer)return json({error:"Lecturer only"},403);
    const cnt=await env.DB.prepare("SELECT COUNT(*) c FROM uni_scores WHERE course_id=?").bind(courseId).first();
    if(!cnt.c)return json({error:"Enter scores before submitting"},400);
    const sig=await env.DB.prepare("SELECT id FROM uni_approval_assets WHERE institution_id=? AND user_id=? AND kind='signature'").bind(instId,user.id).first();
    await env.DB.prepare("UPDATE uni_courses SET approval_status='pending',submitted_by=?,submitted_at=?,approval_note=NULL WHERE id=?").bind(user.id,now(),courseId).run();
    await audit(env,instId,user.id,"results_submitted",course.code);
    return json({ok:true,status:"pending",hasSignature:!!sig})}
   if(action==="approve"||action==="reject"){
    if(!canApprove)return json({error:"HOD, Dean, Exam Officer or Admin only"},403);
    if(course.approval_status!=="pending")return json({error:"Result is not pending approval. Current: "+course.approval_status},400);
    const st=action==="approve"?"approved":"rejected";
    await env.DB.prepare("UPDATE uni_courses SET approval_status=?,approved_by=?,approved_at=?,approval_note=? WHERE id=?").bind(st,user.id,now(),body.note||null,courseId).run();
    await audit(env,instId,user.id,"results_"+st,course.code+" "+(body.note||""));
    const assets=(await env.DB.prepare("SELECT kind FROM uni_approval_assets WHERE institution_id=? AND user_id=?").bind(instId,user.id).all()).results.map(x=>x.kind);
    return json({ok:true,status:st,hasSignature:assets.includes("signature"),hasSeal:assets.includes("seal")})}
   return json({error:"Unknown action"},404)}
  if(path==="/uni/scores"&&req.method==="POST"){if(!isLecturer||!instId)return json({error:"Lecturer only"},403);
   const course=await env.DB.prepare("SELECT * FROM uni_courses WHERE id=? AND institution_id=?").bind(body.courseId,instId).first();
   if(!course)return json({error:"Course not found"},404);
   if(course.approval_status==="approved"&&!canApprove)return json({error:"Approved result is locked. Ask HOD to reject/unlock first"},403);
   const list=Array.isArray(body.scores)?body.scores:[body];let saved=0;
   for(const s of list){let ca=s.caScore===""||s.caScore==null?null:Number(s.caScore),ex=s.examScore===""||s.examScore==null?null:Number(s.examScore);
    let total=s.totalScore===""||s.totalScore==null?(ca||0)+(ex||0):Number(s.totalScore);
    if(!s.studentId||isNaN(total)||total<0||total>100)continue;
    const[g,gp]=gradeOf(total);
    await env.DB.prepare("INSERT INTO uni_scores(id,institution_id,student_id,course_id,ca_score,exam_score,total_score,grade,grade_point,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(student_id,course_id) DO UPDATE SET ca_score=excluded.ca_score,exam_score=excluded.exam_score,total_score=excluded.total_score,grade=excluded.grade,grade_point=excluded.grade_point,updated_at=excluded.updated_at").bind(id(),instId,s.studentId,course.id,ca,ex,total,g,gp,user.id,now(),now()).run();saved++}
   await env.DB.prepare("UPDATE uni_courses SET approval_status='draft' WHERE id=?").bind(course.id).run();
   return json({ok:true,saved,status:"draft"})}
  if(path==="/uni/results"&&req.method==="GET"){if(!isStaff||!instId)return json({error:"Staff only"},403);
   const session=url.searchParams.get("session")||"",semester=url.searchParams.get("semester")||"";
   const students=(await env.DB.prepare("SELECT * FROM uni_students WHERE institution_id=? ORDER BY reg_no").bind(instId).all()).results;
   const rows=(await env.DB.prepare("SELECT sc.*,c.code,c.title,c.credit_units,c.semester,c.session,c.approval_status FROM uni_scores sc JOIN uni_courses c ON c.id=sc.course_id WHERE sc.institution_id=?").bind(instId).all()).results;
   const out=students.map(st=>{const mine=rows.filter(r=>r.student_id===st.id);
    const sem=mine.filter(r=>(!session||r.session===session)&&(!semester||r.semester===semester));
    const approved=mine.filter(r=>r.approval_status==="approved");
    const gpa=calcGpa(sem),cgpa=calcGpa(mine),approvedCgpa=calcGpa(approved);
    return{...st,...feeInfo(st),fees:feeInfo(st),scores:sem,allScores:mine,gpa,cgpa,approvedCgpa,degreeClass:classOf(cgpa),approvedClass:classOf(approvedCgpa)}});
   return json({ok:true,students:out})}
  if(path.startsWith("/uni/transcript/")&&req.method==="GET"){
   const studentId=path.split("/").filter(Boolean)[2];
   const st=await env.DB.prepare("SELECT * FROM uni_students WHERE id=? AND institution_id=?").bind(studentId,instId).first();
   if(!st)return json({error:"Student not found"},404);
   if(isLearner){const mine=await findMyStudent(env,user,"uni_students");if(!mine||mine.id!==st.id)return json({error:"You can only print your own transcript"},403);
    const fees=feeInfo(st);if(!fees.cleared)return json({error:`Clear your fees before printing transcript. Balance ₦${fees.balance.toLocaleString()}`,fees,canPrintTranscript:false},403);}
   else if(!isStaff)return json({error:"Staff or student only"},403);
   const data=await transcriptData(env,instId,st);data.canPrintTranscript=isStaff||data.fees.cleared;return json(data)}
  if(path==="/exams"&&req.method==="GET"){if(!user||!instId)return json({error:"Institution user only"},403);const q=isLearner||user.role==="parent"?"SELECT * FROM exams WHERE institution_id=? AND status='published' ORDER BY created_at DESC":"SELECT * FROM exams WHERE institution_id=? ORDER BY created_at DESC";
   const r=await env.DB.prepare(q).bind(instId).all();return json({ok:true,exams:r.results})}
  if(path==="/exams"&&req.method==="POST"){if(!isStaff||!instId)return json({error:"Staff only"},403);const eid=id();
   await env.DB.prepare("INSERT INTO exams(id,institution_id,class_id,subject_id,title,duration_minutes,status,created_by,created_at) VALUES(?,?,?,?,?,?,'draft',?,?)").bind(eid,instId,body.classId||null,body.subjectId||null,body.title,body.durationMinutes||30,user.id,now()).run();return json({ok:true,id:eid})}
  if(path.startsWith("/exams/")&&path.endsWith("/questions")&&req.method==="POST"){if(!isStaff)return json({error:"Staff only"},403);const eid=path.split("/")[2],qid=id();
   await env.DB.prepare("INSERT INTO questions(id,exam_id,institution_id,question_text,option_a,option_b,option_c,option_d,correct_option,marks,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)").bind(qid,eid,instId,body.questionText,body.optionA,body.optionB,body.optionC,body.optionD,body.correctOption,body.marks||1,now()).run();return json({ok:true,id:qid})}
  if(path.startsWith("/exams/")&&path.endsWith("/questions")&&req.method==="GET"){const eid=path.split("/")[2],cols=isLearner?"id,question_text,option_a,option_b,option_c,option_d,marks":"*";
   const r=await env.DB.prepare(`SELECT ${cols} FROM questions WHERE exam_id=? AND institution_id=?`).bind(eid,instId).all();return json({ok:true,questions:r.results})}
  if(path.startsWith("/exams/")&&path.endsWith("/publish")){if(!isStaff)return json({error:"Staff only"},403);const eid=path.split("/")[2];
   await env.DB.prepare("UPDATE exams SET status='published' WHERE id=? AND institution_id=?").bind(eid,instId).run();return json({ok:true})}
  if(path.startsWith("/exams/")&&path.endsWith("/submit")){if(!isLearner)return json({error:"Student only"},403);const eid=path.split("/")[2];
   const qs=await env.DB.prepare("SELECT * FROM questions WHERE exam_id=? AND institution_id=?").bind(eid,instId).all();let score=0,total=0;const aid=id();
   const st=[env.DB.prepare("INSERT INTO attempts(id,exam_id,student_id,institution_id,score,total_marks,status,started_at,submitted_at) VALUES(?,?,?,?,0,0,'submitted',?,?)").bind(aid,eid,user.id,instId,now(),now())];
   for(const q of qs.results){total+=q.marks;const sel=(body.answers?.[q.id]||"").toUpperCase(),ok=sel===q.correct_option?1:0;if(ok)score+=q.marks;
    st.push(env.DB.prepare("INSERT INTO answers(id,attempt_id,question_id,selected_option,is_correct) VALUES(?,?,?,?,?)").bind(id(),aid,q.id,sel||null,ok))}
   st.push(env.DB.prepare("UPDATE attempts SET score=?,total_marks=? WHERE id=?").bind(score,total,aid));await env.DB.batch(st);return json({ok:true,score,totalMarks:total})}
  if(path==="/results"){if(!isStaff)return json({error:"Staff only"},403);
   const r=await env.DB.prepare("SELECT a.*,u.full_name student_name,e.title exam_title FROM attempts a JOIN users u ON u.id=a.student_id JOIN exams e ON e.id=a.exam_id WHERE a.institution_id=? ORDER BY a.submitted_at DESC").bind(instId).all();return json({ok:true,results:r.results})}
  return json({error:"Route not found"},404);
 }catch(e){return json({error:e.message},500)}
}}
