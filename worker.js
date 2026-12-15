// deploy 1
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
   if(u.institution_id){const inst=await env.DB.prepare("SELECT status,subscription_expiry FROM institutions WHERE id=?").bind(u.institution_id).first();if(!inst||inst.status!=="active")return json({error:"Institution is not active"},403);if(inst.subscription_expiry&&inst.subscription_expiry<now())return json({error:"Subscription expired"},403)}
   const token=id()+id(),exp=new Date(Date.now()+7*864e5).toISOString();
   await env.DB.prepare("INSERT INTO sessions(id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)").bind(id(),u.id,await hash(token),exp,now()).run();
   return json({ok:true,token,user:{id:u.id,fullName:u.full_name,email:u.email,role:u.role,institutionId:u.institution_id}});
  }
  const user=await auth(req,env);
  if(path==="/auth/me"){if(!user)return json({error:"Unauthorized"},401);return json({ok:true,user:{id:user.id,fullName:user.full_name,email:user.email,role:user.role,institutionId:user.institution_id}})}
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
   await env.DB.batch([
    env.DB.prepare("INSERT INTO institutions(id,name,type,scope,email,phone,address,status,subscription_start,subscription_expiry,student_limit,created_at) VALUES(?,?,?,'institution',?,?,?,'active',?,?,?,?)").bind(instId,body.institutionName,body.type||"school",body.email.toLowerCase(),body.phone||null,body.address||null,start,expiry,body.studentLimit||500,now()),
    env.DB.prepare("INSERT INTO users(id,institution_id,full_name,email,phone,password_hash,role,status,created_at) VALUES(?,?,?,?,?,?,'institution_admin','active',?)").bind(adminId,instId,body.adminName,body.email.toLowerCase(),body.phone||null,await passHash(body.password),now()),
    env.DB.prepare("UPDATE activation_pins SET status='used',institution_id=?,used_at=? WHERE id=?").bind(instId,now(),pin.id)
   ]);
   await audit(env,instId,adminId,"institution_activated",body.institutionName);
   return json({ok:true,message:"Institution activated",institutionId:instId,subscriptionExpiry:expiry});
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
  return json({error:"Route not found"},404);
 }catch(e){return json({error:e.message},500)}
}}
