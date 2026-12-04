/**
 * NEXUS SOCIAL API — Cloudflare Worker + Firebase Auth/Firestore
 * Contact discovery and opt-in nearby presence enabled
 * Required secret: FIREBASE_SERVICE_ACCOUNT_JSON
 * Optional vars: APP_ORIGIN, FIREBASE_WEB_API_KEY
 */
const PROJECT_ID = "field-guard-4cbb8";
const DEFAULT_WEB_API_KEY = "AIzaSyBcAKNEFLwqfnqJt18RsjBjvKIL--e4Tc0";
const AUTH_BASE = "https://identitytoolkit.googleapis.com/v1";
const FIRESTORE_BASE = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents`;
let cachedServiceToken = "";
let cachedServiceTokenExpires = 0;

function json(data,status=200,headers={}) {
  return new Response(JSON.stringify(data),{status,headers:{"Content-Type":"application/json; charset=utf-8",...headers}});
}
function cors(origin,env) {
  const allowed=(env.APP_ORIGIN||"").split(",").map(x=>x.trim()).filter(Boolean);
  const ok=origin&&(allowed.includes(origin)||origin==="https://yoursmartsite-com.github.io");
  return {"Access-Control-Allow-Origin":ok?origin:"null","Access-Control-Allow-Methods":"GET, POST, OPTIONS","Access-Control-Allow-Headers":"Content-Type, Authorization","Vary":"Origin"};
}
function field(v) {
  if(v===null||v===undefined)return {nullValue:null};
  if(typeof v==="boolean")return {booleanValue:v};
  if(typeof v==="number")return Number.isInteger(v)?{integerValue:String(v)}:{doubleValue:v};
  if(Array.isArray(v))return {arrayValue:{values:v.map(field)}};
  if(typeof v==="object")return {mapValue:{fields:Object.fromEntries(Object.entries(v).map(([k,x])=>[k,field(x)]))}};
  return {stringValue:String(v)};
}
function unfield(v) {
  if(!v)return null;
  if("stringValue"in v)return v.stringValue;
  if("integerValue"in v)return Number(v.integerValue);
  if("doubleValue"in v)return v.doubleValue;
  if("booleanValue"in v)return v.booleanValue;
  if("nullValue"in v)return null;
  if("arrayValue"in v)return (v.arrayValue.values||[]).map(unfield);
  if("mapValue"in v)return Object.fromEntries(Object.entries(v.mapValue.fields||{}).map(([k,x])=>[k,unfield(x)]));
  return null;
}
function decodeDoc(doc) {
  return {id:doc.name.split("/").pop(),...Object.fromEntries(Object.entries(doc.fields||{}).map(([k,v])=>[k,unfield(v)]))};
}
function encodeFields(data){return Object.fromEntries(Object.entries(data).map(([k,v])=>[k,field(v)]));}
function b64url(bytes){return btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");}
async function serviceToken(env) {
  if(cachedServiceToken&&Date.now()<cachedServiceTokenExpires-60000)return cachedServiceToken;
  const sa=JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON||"{}");
  if(!sa.client_email||!sa.private_key)throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON غير مضبوط في Cloudflare");
  const now=Math.floor(Date.now()/1000),enc=new TextEncoder();
  const header=b64url(enc.encode(JSON.stringify({alg:"RS256",typ:"JWT"})));
  const claim=b64url(enc.encode(JSON.stringify({iss:sa.client_email,sub:sa.client_email,aud:"https://oauth2.googleapis.com/token",iat:now,exp:now+3600,scope:"https://www.googleapis.com/auth/datastore"})));
  const unsigned=header+"."+claim;
  const pem=sa.private_key.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g,"");
  const der=Uint8Array.from(atob(pem),c=>c.charCodeAt(0));
  const key=await crypto.subtle.importKey("pkcs8",der,{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["sign"]);
  const sig=await crypto.subtle.sign("RSASSA-PKCS1-v1_5",key,enc.encode(unsigned));
  const res=await fetch("https://oauth2.googleapis.com/token",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({grant_type:"urn:ietf:params:oauth:grant-type:jwt-bearer",assertion:unsigned+"."+b64url(sig)})});
  const data=await res.json();
  if(!res.ok)throw new Error(data.error_description||data.error||"Google token exchange failed");
  cachedServiceToken=data.access_token;
  cachedServiceTokenExpires=Date.now()+Number(data.expires_in||3600)*1000;
  return cachedServiceToken;
}
async function fsRequest(env,path,options={}) {
  const token=await serviceToken(env);
  const res=await fetch(FIRESTORE_BASE+path,{...options,headers:{Authorization:"Bearer "+token,"Content-Type":"application/json",...(options.headers||{})}});
  const body=await res.json().catch(()=>({}));
  if(!res.ok&&res.status!==404)throw new Error(body.error?.message||"Firestore request failed");
  return {status:res.status,body};
}
async function getDoc(env,collection,id) {
  const r=await fsRequest(env,`/${collection}/${encodeURIComponent(id)}`);
  return r.status===404?null:decodeDoc(r.body);
}
async function putDoc(env,collection,id,data) {
  const r=await fsRequest(env,`/${collection}/${encodeURIComponent(id)}`,{method:"PATCH",body:JSON.stringify({fields:encodeFields(data)})});
  return r.body;
}
async function deleteDoc(env,collection,id) {
  const r=await fsRequest(env,`/${collection}/${encodeURIComponent(id)}`,{method:"DELETE"});
  return r.status===200||r.status===204||r.status===404;
}
async function listDocs(env,collection,limit=100) {
  const r=await fsRequest(env,":runQuery",{method:"POST",body:JSON.stringify({structuredQuery:{from:[{collectionId:collection}],limit}})});
  return (Array.isArray(r.body)?r.body:[]).filter(x=>x.document).map(x=>decodeDoc(x.document));
}
function apiKey(env){return env.FIREBASE_WEB_API_KEY||DEFAULT_WEB_API_KEY;}
async function authPost(env,endpoint,payload) {
  const r=await fetch(`${AUTH_BASE}/${endpoint}?key=${apiKey(env)}`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
  const data=await r.json();
  if(!r.ok) {
    const code=data.error?.message||"AUTH_FAILED";
    const messages={EMAIL_EXISTS:"البريد الإلكتروني مسجل بالفعل",INVALID_EMAIL:"البريد الإلكتروني غير صحيح",WEAK_PASSWORD:"كلمة المرور ضعيفة؛ استخدم 8 أحرف على الأقل",EMAIL_NOT_FOUND:"الحساب غير موجود",INVALID_PASSWORD:"كلمة المرور غير صحيحة",INVALID_LOGIN_CREDENTIALS:"البريد أو كلمة المرور غير صحيحة",USER_DISABLED:"هذا الحساب موقوف"};
    throw new Error(messages[code]||code);
  }
  return data;
}
async function currentUser(request,env) {
  const token=(request.headers.get("Authorization")||"").replace(/^Bearer\s+/i,"");
  if(!token)throw new Error("سجّل الدخول أولاً");
  const r=await fetch(`${AUTH_BASE}/accounts:lookup?key=${apiKey(env)}`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({idToken:token})});
  const data=await r.json();
  if(!r.ok||!data.users?.[0])throw new Error("انتهت جلسة الدخول؛ سجّل الدخول مرة أخرى");
  return data.users[0];
}
async function mustUser(request,env) {
  const auth=await currentUser(request,env);
  const profile=await getDoc(env,"social_users",auth.localId);
  if(profile?.disabled)throw new Error("هذا الحساب موقوف");
  return {auth,profile:profile||{uid:auth.localId,name:auth.displayName||auth.email?.split("@")[0]||"عضو",username:"",bio:"",avatar:""}};
}
function safeText(value,max=2000){return String(value||"").trim().slice(0,max);}
async function hashPhone(value){let n=String(value||"").replace(/[^0-9+]/g,"");if(n.startsWith("00"))n="+"+n.slice(2);if(!n.startsWith("+")){n=n.replace(/\D/g,"");if(n.startsWith("20"))n="+"+n;else if(n.startsWith("0"))n="+20"+n.slice(1);else if(/^1[0125]\d{8}$/.test(n))n="+20"+n;}const d=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(n));return [...new Uint8Array(d)].map(x=>x.toString(16).padStart(2,"0")).join("");}
function distanceKm(a,b,c,d){const r=x=>x*Math.PI/180,v=Math.sin(r(c-a)/2)**2+Math.cos(r(a))*Math.cos(r(c))*Math.sin(r(d-b)/2)**2;return 12742*Math.asin(Math.sqrt(v));}
async function canViewPost(env,post,viewerUid){
  if(!post)return false;
  if(post.authorUid===viewerUid||post.visibility==="public")return true;
  if(post.visibility==="private")return false;
  if(post.visibility==="friends"){
    const friendship=await getDoc(env,"social_friendships",[viewerUid,post.authorUid].sort().join("_"));
    return Boolean(friendship);
  }
  return false;
}
async function notify(env,toUid,type,text,actorUid){
  if(!toUid||toUid===actorUid)return;
  const actor=actorUid?await getDoc(env,"social_users",actorUid):null;
  const id=crypto.randomUUID();
  await putDoc(env,"social_notifications",id,{toUid,type,text,actorUid,actorName:actor?.name||"عضو",actorAvatar:actor?.avatar||"",read:false,createdAt:Date.now()});
}
async function route(request,env) {
  const url=new URL(request.url),path=url.pathname,method=request.method;
  if(method==="GET"&&(path==="/"||path==="/api/health"))return json({success:true,service:"NEXUS SOCIAL PRO API",status:"online",firebaseProject:PROJECT_ID,firebaseConfigured:Boolean(env.FIREBASE_SERVICE_ACCOUNT_JSON)});
  if(method==="POST"&&path==="/api/social/audio-upload"){
    try{
      const {auth}=await mustUser(request,env);
      const form=await request.formData(),file=form.get("file");
      if(!file||typeof file.arrayBuffer!=="function")return json({success:false,message:"سجّل رسالة صوتية أولاً"},400);
      const allowed={"audio/webm":true,"audio/ogg":true,"audio/mp4":true,"audio/mpeg":true,"audio/wav":true,"audio/x-wav":true};
      if(!allowed[file.type])return json({success:false,message:"صيغة التسجيل الصوتي غير مدعومة على هذا الجهاز"},415);
      if(file.size>10*1024*1024)return json({success:false,message:"الرسالة الصوتية يجب ألا تتجاوز 10 ميجابايت"},413);
      const cloud=env.CLOUDINARY_CLOUD_NAME||"g21wbsl1";
      const preset=env.CLOUDINARY_UPLOAD_PRESET||"zein_rahaf_products";
      const upload=new FormData();
      upload.append("file",file,file.name||"voice-message");
      upload.append("upload_preset",preset);
      upload.append("folder","nexus-social/audio");
      upload.append("context","owner_uid="+auth.localId);
      const response=await fetch("https://api.cloudinary.com/v1_1/"+encodeURIComponent(cloud)+"/video/upload",{method:"POST",body:upload});
      const result=await response.json().catch(()=>({}));
      if(!response.ok||!result.secure_url)throw new Error(result.error?.message||"فشل رفع الرسالة الصوتية إلى Cloudinary");
      return json({success:true,url:result.secure_url,publicId:result.public_id,provider:"cloudinary"});
    }catch(error){const message=error.message||"تعذر رفع الرسالة الصوتية";return json({success:false,message},/سجّل الدخول|جلسة الدخول/.test(message)?401:500);}
  }
  if(method==="POST"&&path==="/api/social/upload"){
    try{
      const {auth}=await mustUser(request,env),form=await request.formData(),file=form.get("file");
      if(!file||typeof file.arrayBuffer!=="function")return json({success:false,message:"اختر ملفاً أولاً"},400);
      const isVideo=String(file.type||"").startsWith("video/"),images=["image/jpeg","image/png","image/webp","image/gif"],videos=["video/mp4","video/webm","video/quicktime"];
      if(!(isVideo?videos:images).includes(file.type))return json({success:false,message:"نوع الملف غير مدعوم"},415);
      const limit=isVideo?30*1024*1024:8*1024*1024;if(file.size>limit)return json({success:false,message:isVideo?"الفيديو يجب ألا يتجاوز 30 ميجابايت":"الصورة يجب ألا تتجاوز 8 ميجابايت"},413);
      const cloud=env.CLOUDINARY_CLOUD_NAME||"g21wbsl1",preset=env.CLOUDINARY_UPLOAD_PRESET||"zein_rahaf_products",upload=new FormData();
      upload.append("file",file,file.name||"social-story");upload.append("upload_preset",preset);upload.append("folder","nexus-social/stories");upload.append("context","owner_uid="+auth.localId);
      const resourceType=isVideo?"video":"image",response=await fetch("https://api.cloudinary.com/v1_1/"+encodeURIComponent(cloud)+"/"+resourceType+"/upload",{method:"POST",body:upload}),result=await response.json().catch(()=>({}));
      if(!response.ok||!result.secure_url)throw new Error(result.error?.message||"فشل رفع الوسائط إلى Cloudinary");
      return json({success:true,url:result.secure_url,publicId:result.public_id,provider:"cloudinary",mediaType:resourceType});
    }catch(error){const message=error.message||"تعذر رفع الملف";return json({success:false,message},/سجّل الدخول|جلسة الدخول/.test(message)?401:500);}
  }
  let body={};
  if(method==="POST"){try{body=await request.json();}catch{return json({success:false,message:"بيانات الطلب غير صالحة"},400);}}
  try {
    if(method==="POST"&&path==="/api/social/register"){
      const email=safeText(body.email,160).toLowerCase(),password=String(body.password||""),name=safeText(body.name,50),username=safeText(body.username,24).toLowerCase().replace(/[^a-z0-9_.]/g,"");
      if(!/^\S+@\S+\.\S+$/.test(email)||password.length<8||name.length<2||username.length<3)return json({success:false,message:"أدخل اسماً وبريداً صحيحاً واسم مستخدم من 3 أحرف وكلمة مرور 8 أحرف على الأقل"},400);
      const usernameRecord=await getDoc(env,"social_usernames",username);
      const existing=usernameRecord?[]:await listDocs(env,"social_users",500);
      if(usernameRecord||existing.some(x=>x.username===username))return json({success:false,message:"اسم المستخدم مستخدم بالفعل"},409);
      const account=await authPost(env,"accounts:signUp",{email,password,returnSecureToken:true});
      const phone=safeText(body.phone,30),phoneHash=phone?await hashPhone(phone):"";
      const profile={uid:account.localId,name,username,phone,phoneHash,bio:"",avatar:"",createdAt:Date.now(),disabled:false};
      await putDoc(env,"social_users",account.localId,profile);
      await putDoc(env,"social_usernames",username,{uid:account.localId,createdAt:Date.now()});
      return json({success:true,idToken:account.idToken,refreshToken:account.refreshToken,expiresIn:account.expiresIn,profile});
    }
    if(method==="POST"&&path==="/api/social/forgot-password"){
      const email=safeText(body.email,160).toLowerCase();
      if(!/^\S+@\S+\.\S+$/.test(email))return json({success:false,message:"أدخل البريد الإلكتروني الصحيح"},400);
      try{await authPost(env,"accounts:sendOobCode",{requestType:"PASSWORD_RESET",email});}
      catch(error){if(!/الحساب غير موجود|EMAIL_NOT_FOUND|USER_NOT_FOUND/.test(error.message||""))throw error;}
      return json({success:true,message:"إذا كان البريد مسجلاً فسيصلك رابط إعادة تعيين كلمة المرور"});
    }
    if(method==="POST"&&path==="/api/social/login"){
      const email=safeText(body.email,160).toLowerCase(),password=String(body.password||"");
      const account=await authPost(env,"accounts:signInWithPassword",{email,password,returnSecureToken:true});
      const profile=await getDoc(env,"social_users",account.localId);
      if(!profile)return json({success:false,message:"ملف الحساب غير موجود"},404);
      if(profile.disabled)return json({success:false,message:"هذا الحساب موقوف"},403);
      return json({success:true,idToken:account.idToken,refreshToken:account.refreshToken,expiresIn:account.expiresIn,profile});
    }
    if(method==="GET"&&path==="/api/social/feed"){
      const {auth}=await mustUser(request,env);
      const [posts,users,friendships,comments]=await Promise.all([
        listDocs(env,"social_posts",100),listDocs(env,"social_users",500),
        listDocs(env,"social_friendships",500),listDocs(env,"social_comments",500)
      ]);
      const byId=Object.fromEntries(users.map(u=>[u.uid||u.id,u]));
      const friendIds=new Set([auth.localId,...friendships.filter(f=>(f.members||[]).includes(auth.localId)).flatMap(f=>f.members||[])]);
      const visible=posts.filter(p=>p.visibility==="public"||p.authorUid===auth.localId||(p.visibility==="friends"&&friendIds.has(p.authorUid))).sort((a,b)=>(b.createdAt||0)-(a.createdAt||0));
      const commentsByPost={};
      comments.forEach(c=>{(commentsByPost[c.postId] ||= []).push(c);});
      return json({success:true,posts:visible.map(p=>({...p,author:byId[p.authorUid]?.name||p.authorName||"عضو",authorAvatar:byId[p.authorUid]?.avatar||"",likedByMe:(p.likes||[]).includes(auth.localId),comments:(commentsByPost[p.id]||[]).sort((a,b)=>a.createdAt-b.createdAt)}))});
    }
    if(method==="POST"&&path==="/api/social/posts"){
      const {auth,profile}=await mustUser(request,env);
      const text=safeText(body.text,4000),rawImage=String(body.image||""),image=safeText(rawImage,1800),visibility=["public","friends","private"].includes(body.visibility)?body.visibility:"public";
      if(!text&&!image)return json({success:false,message:"اكتب منشوراً أو أضف صورة"},400);
      if(image.length>1800&&!/^https:\/\//.test(image))return json({success:false,message:"الصورة يجب رفعها إلى رابط تخزين آمن؛ لا تستخدم Base64"},413);
      const id=crypto.randomUUID(),post={authorUid:auth.localId,authorName:profile.name,text,image,visibility,likes:[],commentsCount:0,createdAt:Date.now(),updatedAt:Date.now()};
      await putDoc(env,"social_posts",id,post);
      return json({success:true,post:{id,...post,author:profile.name,likedByMe:false}});
    }
    if(method==="POST"&&path==="/api/social/posts/delete"){
      const {auth}=await mustUser(request,env),id=safeText(body.postId,100),post=await getDoc(env,"social_posts",id);
      if(!post)return json({success:false,message:"المنشور غير موجود"},404);
      if(post.authorUid!==auth.localId)return json({success:false,message:"لا يمكنك حذف منشور شخص آخر"},403);
      await fsRequest(env,`/social_posts/${encodeURIComponent(id)}`,{method:"DELETE"});
      return json({success:true});
    }
    if(method==="POST"&&path==="/api/social/posts/like"){
      const {auth}=await mustUser(request,env),id=safeText(body.postId,100);
      const post=await getDoc(env,"social_posts",id);if(!post)return json({success:false,message:"المنشور غير موجود"},404);
      if(!await canViewPost(env,post,auth.localId))return json({success:false,message:"لا يمكنك التفاعل مع هذا المنشور"},403);
      const likes=Array.isArray(post.likes)?post.likes:[];
      const next=likes.includes(auth.localId)?likes.filter(x=>x!==auth.localId):[...likes,auth.localId];
      await putDoc(env,"social_posts",id,{...post,likes:next,updatedAt:Date.now()});
      if(!likes.includes(auth.localId))await notify(env,post.authorUid,"like","أعجب شخص بمنشورك",auth.localId);
      return json({success:true,likes:next.length,liked:next.includes(auth.localId)});
    }
    if(method==="POST"&&path==="/api/social/posts/comment"){
      const {auth,profile}=await mustUser(request,env),postId=safeText(body.postId,100),text=safeText(body.text,1000);
      if(!text)return json({success:false,message:"اكتب تعليقاً"},400);
      const post=await getDoc(env,"social_posts",postId);if(!post)return json({success:false,message:"المنشور غير موجود"},404);
      if(!await canViewPost(env,post,auth.localId))return json({success:false,message:"لا يمكنك التعليق على هذا المنشور"},403);
      const id=crypto.randomUUID(),comment={postId,authorUid:auth.localId,authorName:profile.name,text,createdAt:Date.now()};
      await putDoc(env,"social_comments",id,comment);
      await putDoc(env,"social_posts",postId,{...post,commentsCount:(post.commentsCount||0)+1,updatedAt:Date.now()});
      await notify(env,post.authorUid,"comment","أضاف شخص تعليقاً على منشورك",auth.localId);
      return json({success:true,comment:{id,...comment}});
    }
    if(method==="GET"&&path==="/api/social/comments"){
      const {auth}=await mustUser(request,env),postId=safeText(url.searchParams.get("postId"),100);
      const post=await getDoc(env,"social_posts",postId);
      if(!post)return json({success:false,message:"المنشور غير موجود"},404);
      if(!await canViewPost(env,post,auth.localId))return json({success:false,message:"ليس لديك إذن لعرض تعليقات هذا المنشور"},403);
      const comments=(await listDocs(env,"social_comments",500)).filter(c=>c.postId===postId).sort((a,b)=>(a.createdAt||0)-(b.createdAt||0));
      return json({success:true,comments});
    }

    if(method==="POST"&&path==="/api/social/contacts/match"){
      const {auth}=await mustUser(request,env),hashes=[...new Set((Array.isArray(body.hashes)?body.hashes:[]).filter(x=>/^[a-f0-9]{64}$/i.test(String(x))).slice(0,2000))],set=new Set(hashes);
      const users=await listDocs(env,"social_users",500),matches=users.filter(p=>(p.uid||p.id)!==auth.localId&&!p.disabled&&p.phoneHash&&set.has(p.phoneHash)).map(p=>({uid:p.uid||p.id,name:p.name,username:p.username,avatar:p.avatar}));
      return json({success:true,matches});
    }
    if(method==="POST"&&path==="/api/social/nearby"){
      const {auth,profile}=await mustUser(request,env);
      if(body.enabled!==true){await putDoc(env,"social_users",auth.localId,{...profile,nearbyEnabled:false,nearbyLat:null,nearbyLng:null,nearbyAt:0});return json({success:true,nearby:[]});}
      const lat=Number(body.latitude),lng=Number(body.longitude);
      if(!Number.isFinite(lat)||!Number.isFinite(lng)||Math.abs(lat)>90||Math.abs(lng)>180)return json({success:false,message:"إحداثيات الموقع غير صحيحة"},400);
      await putDoc(env,"social_users",auth.localId,{...profile,nearbyEnabled:true,nearbyLat:lat,nearbyLng:lng,nearbyAt:Date.now()});
      const users=await listDocs(env,"social_users",500),now=Date.now();
      const nearby=users.filter(p=>(p.uid||p.id)!==auth.localId&&p.nearbyEnabled&&now-Number(p.nearbyAt||0)<900000).map(p=>({uid:p.uid||p.id,name:p.name,distanceKm:distanceKm(lat,lng,Number(p.nearbyLat),Number(p.nearbyLng))})).filter(p=>p.distanceKm<=10).sort((a,b)=>a.distanceKm-b.distanceKm).slice(0,50).map(p=>({...p,distanceKm:Math.max(.1,Math.round(p.distanceKm*10)/10)}));
      return json({success:true,nearby});
    }
    if(method==="GET"&&path==="/api/social/people"){
      await mustUser(request,env);
      const q=safeText(url.searchParams.get("q"),50).toLowerCase();
      const people=(await listDocs(env,"social_users",300)).filter(p=>!p.disabled&&(!q||String(p.name||"").toLowerCase().includes(q)||String(p.username||"").toLowerCase().includes(q))).slice(0,80);
      return json({success:true,people:people.map(({uid,id,name,username,bio,avatar})=>({uid:uid||id,name,username,bio,avatar}))});
    }
    if(method==="POST"&&path==="/api/social/friends/request"){
      const {auth,profile}=await mustUser(request,env),toUid=safeText(body.toUid,100);
      if(!toUid||toUid===auth.localId)return json({success:false,message:"اختر مستخدماً آخر"},400);
      const target=await getDoc(env,"social_users",toUid);if(!target||target.disabled)return json({success:false,message:"المستخدم غير موجود"},404);
      const pairId=[auth.localId,toUid].sort().join("_");
      if(await getDoc(env,"social_friendships",pairId))return json({success:true,message:"هذا المستخدم ضمن أصدقائك بالفعل"});
      const directedId=auth.localId+"_"+toUid,reverseId=toUid+"_"+auth.localId;
      const [sameDirection,reverseDirection,legacy]=await Promise.all([
        getDoc(env,"social_friend_requests",directedId),
        getDoc(env,"social_friend_requests",reverseId),
        getDoc(env,"social_friend_requests",pairId)
      ]);
      const samePending=[sameDirection,legacy].some(r=>r&&r.status==="pending"&&r.fromUid===auth.localId&&r.toUid===toUid);
      if(samePending)return json({success:true,message:"طلب الصداقة مُرسل بالفعل، في انتظار الرد"});
      const reversePending=[reverseDirection,legacy].find(r=>r&&r.status==="pending"&&r.fromUid===toUid&&r.toUid===auth.localId);
      if(reversePending){
        return json({success:true,message:"هذا المستخدم أرسل لك طلب صداقة بالفعل؛ افتح الطلبات الواردة واقبله إذا كنت ترغب"});
      }
      await putDoc(env,"social_friend_requests",directedId,{fromUid:auth.localId,toUid,status:"pending",fromName:profile.name,createdAt:Date.now()});
      await notify(env,toUid,"friend_request","أرسل لك "+profile.name+" طلب صداقة",auth.localId);
      return json({success:true,message:"تم إرسال طلب الصداقة"});
    }
    if(method==="POST"&&path==="/api/social/friends/respond"){
      const {auth}=await mustUser(request,env),id=safeText(body.requestId,200),action=body.action;
      const req=await getDoc(env,"social_friend_requests",id);
      if(!req||req.toUid!==auth.localId||req.status!=="pending")return json({success:false,message:"طلب الصداقة غير متاح"},404);
      if(action==="accept"){
        await putDoc(env,"social_friendships",[req.fromUid,req.toUid].sort().join("_"),{members:[req.fromUid,req.toUid],createdAt:Date.now()});
        await notify(env,req.fromUid,"friend_accept","تم قبول طلب الصداقة",auth.localId);
      }
      await putDoc(env,"social_friend_requests",id,{...req,status:action==="accept"?"accepted":"rejected",updatedAt:Date.now()});
      return json({success:true});
    }
    if(method==="GET"&&path==="/api/social/friends"){
      const {auth}=await mustUser(request,env);
      const all=await listDocs(env,"social_friendships",500),users=await listDocs(env,"social_users",500);
      const ids=all.filter(f=>(f.members||[]).includes(auth.localId)).flatMap(f=>f.members||[]).filter(x=>x!==auth.localId);
      return json({success:true,friends:users.filter(u=>ids.includes(u.uid||u.id)).map(u=>({uid:u.uid||u.id,name:u.name,username:u.username,avatar:u.avatar}))});
    }
    if(method==="POST"&&path==="/api/social/stories"){
      const {auth,profile}=await mustUser(request,env),text=safeText(body.text,1000),mediaUrl=safeText(body.mediaUrl||body.image,1800),mediaType=["image","video"].includes(body.mediaType)?body.mediaType:(mediaUrl?"image":"text");
      if(!text&&!mediaUrl)return json({success:false,message:"أضف كتابة أو صورة أو فيديو للقصة"},400);
      if(mediaUrl&&!/^https:\/\//i.test(mediaUrl))return json({success:false,message:"رابط الوسائط غير آمن"},400);
      const id=crypto.randomUUID(),story={authorUid:auth.localId,authorName:profile.name,text,image:mediaType==="image"?mediaUrl:"",mediaUrl,mediaType,createdAt:Date.now(),expiresAt:Date.now()+86400000};
      await putDoc(env,"social_stories",id,story);return json({success:true,story:{id,...story}});
    }
    if(method==="GET"&&path==="/api/social/stories"){
      const {auth}=await mustUser(request,env),users=await listDocs(env,"social_users",500);
      const byId=Object.fromEntries(users.map(u=>[u.uid||u.id,u]));
      const stories=(await listDocs(env,"social_stories",300)).filter(s=>(s.expiresAt||0)>Date.now()).sort((a,b)=>b.createdAt-a.createdAt);
      return json({success:true,stories:stories.map(s=>({...s,author:byId[s.authorUid]?.name||s.authorName||"عضو",authorAvatar:byId[s.authorUid]?.avatar||""}))});
    }
    if(method==="GET"&&path==="/api/social/chats"){
      const {auth}=await mustUser(request,env),all=await listDocs(env,"social_chats",300);
      return json({success:true,chats:all.filter(c=>(c.members||[]).includes(auth.localId)).sort((a,b)=>(b.updatedAt||0)-(a.updatedAt||0))});
    }
    if(method==="POST"&&path==="/api/social/chats"){
      const {auth,profile}=await mustUser(request,env),other=safeText(body.otherUid,100);
      if(!other||other===auth.localId)return json({success:false,message:"اختر صديقاً لبدء المحادثة"},400);
      const friend=await getDoc(env,"social_friendships",[auth.localId,other].sort().join("_"));
      if(!friend)return json({success:false,message:"يمكنك مراسلة أصدقائك فقط"},403);
      const all=await listDocs(env,"social_chats",300),existing=all.find(c=>(c.members||[]).includes(auth.localId)&&(c.members||[]).includes(other));
      if(existing)return json({success:true,chat:existing});
      const otherProfile=await getDoc(env,"social_users",other);
      const id=crypto.randomUUID(),chat={members:[auth.localId,other],memberNames:{[auth.localId]:profile.name,[other]:otherProfile?.name||"عضو"},createdAt:Date.now(),updatedAt:Date.now(),lastMessage:""};
      await putDoc(env,"social_chats",id,chat);
      return json({success:true,chat:{id,...chat}});
    }
    if(method==="GET"&&path==="/api/social/messages"){
      const {auth}=await mustUser(request,env),chatId=safeText(url.searchParams.get("chatId"),100),chat=await getDoc(env,"social_chats",chatId);
      if(!chat||(chat.members||[]).indexOf(auth.localId)<0)return json({success:false,message:"غير مصرح بهذه المحادثة"},403);
      const allMessages=(await listDocs(env,"social_messages",500)).filter(m=>m.chatId===chatId);
      const now=Date.now(),expired=allMessages.filter(m=>m.mediaType==="image"&&m.expiresAt&&Number(m.expiresAt)<=now);
      await Promise.all(expired.map(m=>deleteDoc(env,"social_messages",m.id).catch(()=>false)));
      const messages=allMessages.filter(m=>!(m.mediaType==="image"&&m.expiresAt&&Number(m.expiresAt)<=now)).sort((a,b)=>a.createdAt-b.createdAt);
      return json({success:true,messages});
    }
    if(method==="POST"&&path==="/api/social/messages"){
      const {auth,profile}=await mustUser(request,env),chatId=safeText(body.chatId,100),text=safeText(body.text,4000);
      const audioUrl=safeText(body.audioUrl,1000),imageUrl=safeText(body.imageUrl,1000),durationSeconds=Math.max(0,Math.min(120,Number(body.durationSeconds)||0));
      const requestedExpiry=Number(body.expirySeconds)||0,allowedExpiry=[10,60,3600,86400];
      const expirySeconds=imageUrl&&allowedExpiry.includes(requestedExpiry)?requestedExpiry:0;
      if(!text&&!audioUrl&&!imageUrl)return json({success:false,message:"اكتب رسالة أو أرفق ملفاً"},400);
      if(audioUrl&&!/^https:\/\/res\.cloudinary\.com\/g21wbsl1\//.test(audioUrl))return json({success:false,message:"رابط الرسالة الصوتية غير صالح"},400);
      if(imageUrl&&!/^https:\/\/res\.cloudinary\.com\/g21wbsl1\//.test(imageUrl))return json({success:false,message:"رابط الصورة غير صالح"},400);
      const chat=await getDoc(env,"social_chats",chatId);
      if(!chat||(chat.members||[]).indexOf(auth.localId)<0)return json({success:false,message:"غير مصرح بهذه المحادثة"},403);
      const id=crypto.randomUUID(),message={chatId,senderUid:auth.localId,senderName:profile.name,text,imageUrl:imageUrl||"",audioUrl:audioUrl||"",mediaType:audioUrl?"audio":imageUrl?"image":"text",durationSeconds,expiresAt:expirySeconds?Date.now()+expirySeconds*1000:0,createdAt:Date.now(),readBy:[auth.localId]};
      await putDoc(env,"social_messages",id,message);
      const preview=audioUrl?"🎤 رسالة صوتية":imageUrl?"📷 صورة":text;
      await putDoc(env,"social_chats",chatId,{...chat,lastMessage:preview.slice(0,120),updatedAt:Date.now()});
      const recipient=(chat.members||[]).find(x=>x!==auth.localId);
      await notify(env,recipient,"message",audioUrl?"رسالة صوتية جديدة من "+profile.name:imageUrl?"صورة جديدة من "+profile.name:"رسالة جديدة من "+profile.name,auth.localId);
      return json({success:true,message:{id,...message}});
    }
    if(method==="GET"&&path==="/api/social/requests"){
      const {auth}=await mustUser(request,env),all=await listDocs(env,"social_friend_requests",300);
      const unique=new Map();
      all.filter(r=>r.toUid===auth.localId&&r.status==="pending").sort((a,b)=>(b.createdAt||0)-(a.createdAt||0)).forEach(r=>{if(r.fromUid&&!unique.has(r.fromUid))unique.set(r.fromUid,r);});
      return json({success:true,requests:[...unique.values()]});
    }
    if(method==="GET"&&path==="/api/social/notifications"){
      const {auth}=await mustUser(request,env);
      const notifications=(await listDocs(env,"social_notifications",500)).filter(n=>n.toUid===auth.localId).sort((a,b)=>(b.createdAt||0)-(a.createdAt||0)).slice(0,100);
      const enriched=await Promise.all(notifications.map(async n=>{
        if(n.actorName&&n.actorAvatar!==undefined)return n;
        const actor=n.actorUid?await getDoc(env,"social_users",n.actorUid):null;
        return {...n,actorName:n.actorName||actor?.name||"عضو",actorAvatar:n.actorAvatar||actor?.avatar||""};
      }));
      return json({success:true,notifications:enriched});
    }
    if(method==="POST"&&path==="/api/social/notifications/read"){
      const {auth}=await mustUser(request,env),id=safeText(body.id,100),item=await getDoc(env,"social_notifications",id);
      if(!item||item.toUid!==auth.localId)return json({success:false,message:"الإشعار غير موجود"},404);
      await putDoc(env,"social_notifications",id,{...item,read:true});
      return json({success:true});
    }

    if(method==="GET"&&path==="/api/social/channels"){
      const {auth}=await mustUser(request,env);
      const channels=(await listDocs(env,"social_channels",200)).sort((a,b)=>(b.createdAt||0)-(a.createdAt||0));
      return json({success:true,channels:channels.map(c=>({...c,poll:c.poll?{question:c.poll.question,options:(c.poll.options||[]).map(o=>({label:o.label,votes:(o.voters||[]).length})),votedIndex:(c.poll.options||[]).findIndex(o=>(o.voters||[]).includes(auth.localId))}:null}))});
    }
    if(method==="POST"&&path==="/api/social/channels"){
      const {auth,profile}=await mustUser(request,env),name=safeText(body.name,70),folder=safeText(body.folder,30),text=safeText(body.text,1500);
      if(name.length<2)return json({success:false,message:"اكتب اسم القناة"},400);
      const id=crypto.randomUUID(),channel={ownerUid:auth.localId,ownerName:profile.name,name,folder:folder||"مجتمع",text,createdAt:Date.now(),poll:null};
      await putDoc(env,"social_channels",id,channel);return json({success:true,channel:{id,...channel}});
    }
    if(method==="POST"&&path==="/api/social/channels/poll"){
      const {auth}=await mustUser(request,env),channelId=safeText(body.channelId,100),question=safeText(body.question,300),options=(Array.isArray(body.options)?body.options:[]).map(x=>safeText(x,120)).filter(Boolean).slice(0,6);
      const channel=await getDoc(env,"social_channels",channelId);
      if(!channel||channel.ownerUid!==auth.localId)return json({success:false,message:"صاحب القناة فقط يمكنه إنشاء الاستطلاع"},403);
      if(!question||options.length<2)return json({success:false,message:"أدخل سؤالاً وخيارين على الأقل"},400);
      const poll={question,options:options.map(label=>({label,voters:[]})),createdAt:Date.now()};
      await putDoc(env,"social_channels",channelId,{...channel,poll});return json({success:true});
    }
    if(method==="POST"&&path==="/api/social/channels/vote"){
      const {auth}=await mustUser(request,env),channelId=safeText(body.channelId,100),index=Number(body.index);
      const channel=await getDoc(env,"social_channels",channelId);
      if(!channel?.poll||!Number.isInteger(index)||index<0||index>=channel.poll.options.length)return json({success:false,message:"اختيار الاستطلاع غير صالح"},400);
      const options=channel.poll.options.map((o,i)=>({...o,voters:(o.voters||[]).filter(uid=>uid!==auth.localId)}));
      options[index].voters.push(auth.localId);
      await putDoc(env,"social_channels",channelId,{...channel,poll:{...channel.poll,options}});
      return json({success:true});
    }
    if(method==="GET"&&path==="/api/social/me"){
      const {profile}=await mustUser(request,env);return json({success:true,profile});
    }
    if(method==="POST"&&path==="/api/social/profile"){
      const {auth,profile}=await mustUser(request,env),name=safeText(body.name,50),bio=safeText(body.bio,240),avatar=safeText(body.avatar??profile.avatar??"",1800),phone=safeText(body.phone??profile.phone??"",30);
      if(name.length<2)return json({success:false,message:"الاسم يجب أن يكون حرفين على الأقل"},400);
      const next={...profile,name,bio,avatar,phone,phoneHash:phone?await hashPhone(phone):"",updatedAt:Date.now()};
      await putDoc(env,"social_users",auth.localId,next);return json({success:true,profile:next});
    }
    if(method==="POST"&&path==="/api/social/report"){
      const {auth}=await mustUser(request,env),targetId=safeText(body.targetId,100),reason=safeText(body.reason,500);
      if(!targetId||!reason)return json({success:false,message:"حدد المحتوى وسبب البلاغ"},400);
      const id=crypto.randomUUID();await putDoc(env,"social_reports",id,{reporterUid:auth.localId,targetId,reason,status:"open",createdAt:Date.now()});
      return json({success:true,message:"تم استلام البلاغ"});
    }
    return json({success:false,message:"المسار غير موجود"},404);
  } catch(e) {
    const msg=e.message||"حدث خطأ في الخادم";
    const status=/سجّل الدخول|جلسة الدخول|كلمة المرور غير صحيحة|البريد أو كلمة المرور|الحساب غير موجود/.test(msg)?401:/مسجل بالفعل|مستخدم بالفعل/.test(msg)?409:/غير صحيح|ضعيفة/.test(msg)?400:500;
    return json({success:false,message:msg},status);
  }
}
export default {
  async fetch(request,env) {
    const origin=request.headers.get("Origin")||"",headers=cors(origin,env);
    if(request.method==="OPTIONS")return new Response(null,{status:204,headers});
    const length=Number(request.headers.get("Content-Length")||0),uploadPath=new URL(request.url).pathname,uploadRequest=uploadPath==="/api/social/upload",audioUploadRequest=uploadPath==="/api/social/audio-upload";
    if(length>(audioUploadRequest?10.5*1024*1024:uploadRequest?5.5*1024*1024:65536))return json({success:false,message:"حجم الطلب أكبر من المسموح"},413,headers);
    const response=await route(request,env),out=new Headers(response.headers);
    for(const [k,v] of Object.entries(headers))out.set(k,v);
    out.set("X-Content-Type-Options","nosniff");
    out.set("Referrer-Policy","strict-origin-when-cross-origin");
    out.set("Cache-Control","no-store");
    return new Response(response.body,{status:response.status,headers:out});
  }
};
