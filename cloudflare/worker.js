/**
 * CLUB STAFF API — Cloudflare Worker
 * Required secret: FIREBASE_SERVICE_ACCOUNT_JSON
 * Optional vars: APP_ORIGIN, FIREBASE_WEB_API_KEY
 */
const PROJECT_ID = "field-guard-4cbb8";
const DEFAULT_WEB_API_KEY = "AIzaSyBcAKNEFLwqfnqJt18RsjBjvKIL--e4Tc0";
const AUTH_BASE = "https://identitytoolkit.googleapis.com/v1";
const FIRESTORE_BASE = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents`;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...headers }
  });
}
function cors(origin, env) {
  const allowed = (env.APP_ORIGIN || "").split(",").map(x => x.trim()).filter(Boolean);
  const ok = origin && (allowed.includes(origin) || origin.endsWith(".github.io"));
  return {
    "Access-Control-Allow-Origin": ok ? origin : "null",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Vary": "Origin"
  };
}
function field(v) {
  if (v === null || v === undefined) return { nullValue: null };
  if (typeof v === "boolean") return { booleanValue: v };
  if (typeof v === "number") return Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
  if (Array.isArray(v)) return { arrayValue: { values: v.map(field) } };
  if (typeof v === "object") return { mapValue: { fields: Object.fromEntries(Object.entries(v).map(([k,x]) => [k,field(x)])) } };
  return { stringValue: String(v) };
}
function unfield(v) {
  if (!v) return null;
  if ("stringValue" in v) return v.stringValue;
  if ("integerValue" in v) return Number(v.integerValue);
  if ("doubleValue" in v) return v.doubleValue;
  if ("booleanValue" in v) return v.booleanValue;
  if ("nullValue" in v) return null;
  if ("arrayValue" in v) return (v.arrayValue.values || []).map(unfield);
  if ("mapValue" in v) return Object.fromEntries(Object.entries(v.mapValue.fields || {}).map(([k,x]) => [k,unfield(x)]));
  return null;
}
function decodeDoc(doc) {
  return Object.fromEntries(Object.entries(doc.fields || {}).map(([k,v]) => [k,unfield(v)]));
}
function encodeFields(data) {
  return Object.fromEntries(Object.entries(data).map(([k,v]) => [k,field(v)]));
}
function b64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
}
async function serviceToken(env) {
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON || "{}");
  if (!sa.client_email || !sa.private_key) throw new Error("Service account secret is incomplete");
  const now = Math.floor(Date.now()/1000);
  const enc = new TextEncoder();
  const header = b64url(enc.encode(JSON.stringify({alg:"RS256",typ:"JWT"})));
  const claim = b64url(enc.encode(JSON.stringify({
    iss: sa.client_email, sub: sa.client_email,
    aud: "https://oauth2.googleapis.com/token",
    iat: now, exp: now+3600,
    scope: "https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/identitytoolkit"
  })));
  const unsigned = header + "." + claim;
  const pem = sa.private_key.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g,"");
  const der = Uint8Array.from(atob(pem), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, {name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"}, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(unsigned));
  const assertion = unsigned + "." + b64url(sig);
  const res = await fetch("https://oauth2.googleapis.com/token", {
    method:"POST", headers:{"Content-Type":"application/x-www-form-urlencoded"},
    body:new URLSearchParams({grant_type:"urn:ietf:params:oauth:grant-type:jwt-bearer",assertion})
  });
  const body = await res.json();
  if (!res.ok) throw new Error(body.error_description || body.error || "Google token exchange failed");
  return body.access_token;
}
async function fsRequest(env, path, options = {}) {
  const token = await serviceToken(env);
  const res = await fetch(FIRESTORE_BASE + path, {
    ...options, headers: {Authorization:"Bearer "+token, "Content-Type":"application/json", ...(options.headers||{})}
  });
  const body = await res.json().catch(()=>({}));
  if (!res.ok && res.status !== 404) throw new Error(body.error?.message || "Firestore request failed");
  return {status:res.status, body};
}
async function getDoc(env, collection, id) {
  const r = await fsRequest(env, `/${collection}/${encodeURIComponent(id)}`);
  return r.status === 404 ? null : decodeDoc(r.body);
}
async function putDoc(env, collection, id, data) {
  const r = await fsRequest(env, `/${collection}/${encodeURIComponent(id)}`, {
    method:"PATCH", body:JSON.stringify({fields:encodeFields(data)})
  });
  return r.body;
}
function apiKey(env) { return env.FIREBASE_WEB_API_KEY || DEFAULT_WEB_API_KEY; }
async function lookupIdToken(env, idToken) {
  const r = await fetch(`${AUTH_BASE}/accounts:lookup?key=${apiKey(env)}`, {
    method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({idToken})
  });
  const data = await r.json();
  if (!r.ok || !data.users?.[0]) throw new Error("جلسة الدخول غير صالحة، سجّل الدخول مرة أخرى");
  return data.users[0];
}
async function requireAdmin(request, env) {
  const token = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i,"");
  if (!token) throw new Error("يلزم تسجيل دخول المشرف");
  const user = await lookupIdToken(env, token);
  const admin = await getDoc(env, "admins", user.localId);
  if (!admin || admin.active !== true || !["owner","admin","manager"].includes(admin.role)) {
    throw new Error("الحساب ليس لديه صلاحية إدارة CLUB STAFF");
  }
  return {uid:user.localId, email:user.email || "", role:admin.role};
}
async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2,"0")).join("");
}
function makeCode() {
  return String(1000 + Math.floor(Math.random()*9000));
}
function employeeEmail(code) { return `worker-${code}@clubstaff.invalid`; }
async function authPost(env, endpoint, payload) {
  const r = await fetch(`${AUTH_BASE}/${endpoint}?key=${apiKey(env)}`, {
    method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(payload)
  });
  const data = await r.json();
  if (!r.ok) throw new Error(data.error?.message || "Firebase Authentication failed");
  return data;
}
async function route(request, env) {
  const url = new URL(request.url);
  if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/api/health")) {
    return json({success:true,service:"CLUB STAFF API",status:"online",firebaseProject:PROJECT_ID,
      firebaseConfigured:Boolean(env.FIREBASE_SERVICE_ACCOUNT_JSON),message:"API is running"});
  }
  if (request.method !== "POST") return json({success:false,message:"Method not allowed"},405);

  let body;
  try { body = await request.json(); } catch { return json({success:false,message:"Invalid JSON"},400); }

  try {
    if (url.pathname === "/api/admin/employees") {
      const admin = await requireAdmin(request, env);
      const name = String(body.name || "").trim();
      const role = String(body.role || "موظف نادي").trim();
      const nationalId = String(body.nationalId || "").replace(/\D/g,"");
      if (!name || !/^\d{14}$/.test(nationalId)) return json({success:false,message:"الاسم والرقم القومي المكوّن من 14 رقمًا مطلوبان"},400);
      const nationalIdHash = await sha256Hex(nationalId);
      const duplicate = await fsRequest(env, `:runQuery`, {method:"POST",body:JSON.stringify({structuredQuery:{
        from:[{collectionId:"worker_codes"}],where:{fieldFilter:{field:{fieldPath:"nationalIdHash"},op:"EQUAL",value:{stringValue:nationalIdHash}}},limit:1
      }})});
      if (duplicate.body?.length) return json({success:false,message:"الرقم القومي مسجل بالفعل"},409);
      let code, codeDoc;
      for (let i=0;i<12;i++) {
        code = makeCode(); codeDoc = await getDoc(env,"worker_codes",code);
        if (!codeDoc) break;
      }
      if (!codeDoc) return json({success:false,message:"تعذر إنشاء كود فريد، حاول مرة أخرى"},500);
      const id = crypto.randomUUID();
      await putDoc(env,"employees",id,{name,role,jobCode:code,active:true,activated:false,managerUid:admin.uid,createdAt:Date.now()});
      await putDoc(env,"worker_codes",code,{employeeId:id,nationalIdHash,activated:false,active:true,managerUid:admin.uid});
      return json({success:true,employee:{id,name,role,jobCode:code,activated:false}});
    }
    if (url.pathname === "/api/employee/activate") {
      const code = String(body.code || "").replace(/\D/g,"");
      const nationalId = String(body.nationalId || "").replace(/\D/g,"");
      const password = String(body.password || "");
      if (!/^\d{4}$/.test(code) || !/^\d{14}$/.test(nationalId) || password.length < 8) return json({success:false,message:"راجع الكود والرقم القومي وكلمة المرور (8 أحرف على الأقل)"},400);
      const mapping = await getDoc(env,"worker_codes",code);
      const nationalIdHash = await sha256Hex(nationalId);
      if (!mapping || !mapping.active || mapping.nationalIdHash !== nationalIdHash) return json({success:false,message:"بيانات التفعيل غير صحيحة"},401);
      if (mapping.activated) return json({success:false,message:"الحساب مفعل بالفعل، ادخل بالكود وكلمة المرور"},409);
      const email = employeeEmail(code);
      const account = await authPost(env,"accounts:signUp",{email,password,returnSecureToken:true});
      await putDoc(env,"worker_codes",code,{...mapping,activated:true,uid:account.localId});
      const employee = await getDoc(env,"employees",mapping.employeeId);
      await putDoc(env,"employees",mapping.employeeId,{...employee,activated:true,uid:account.localId});
      return json({success:true,idToken:account.idToken,refreshToken:account.refreshToken,expiresIn:account.expiresIn,
        employee:{id:mapping.employeeId,name:employee.name,role:employee.role,jobCode:code}});
    }
    if (url.pathname === "/api/employee/login") {
      const code = String(body.code || "").replace(/\D/g,"");
      const password = String(body.password || "");
      const mapping = await getDoc(env,"worker_codes",code);
      if (!/^\d{4}$/.test(code) || !mapping?.activated || !mapping.active) return json({success:false,message:"كود الموظف غير صحيح أو غير مفعل"},401);
      const account = await authPost(env,"accounts:signInWithPassword",{email:employeeEmail(code),password,returnSecureToken:true});
      const employee = await getDoc(env,"employees",mapping.employeeId);
      return json({success:true,idToken:account.idToken,refreshToken:account.refreshToken,expiresIn:account.expiresIn,
        employee:{id:mapping.employeeId,name:employee?.name || "",role:employee?.role || "",jobCode:code}});
    }
    if (url.pathname === "/api/employee/location") {
      const token = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i,"");
      const user = await lookupIdToken(env,token);
      const lat = Number(body.lat), lng = Number(body.lng);
      if (!Number.isFinite(lat) || !Number.isFinite(lng) || Math.abs(lat)>90 || Math.abs(lng)>180) return json({success:false,message:"إحداثيات غير صحيحة"},400);
      const code = String(body.code || "").replace(/\D/g,"");
      const mapping = await getDoc(env,"worker_codes",code);
      if (!mapping?.activated || mapping.uid !== user.localId) return json({success:false,message:"غير مصرح بحفظ الموقع"},403);
      const point = {uid:user.localId,employeeId:mapping.employeeId,managerUid:mapping.managerUid,lat,lng,
        accuracy:Number(body.accuracy)||null,tracking:true,updatedAt:Date.now()};
      await putDoc(env,"worker_locations",user.localId,point);
      return json({success:true,saved:true,updatedAt:point.updatedAt});
    }
    if (url.pathname === "/api/admin/employees/list") {
      const admin = await requireAdmin(request,env);
      const token = await serviceToken(env);
      const q = await fetch(FIRESTORE_BASE + ":runQuery", {method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},
        body:JSON.stringify({structuredQuery:{from:[{collectionId:"employees"}],where:{fieldFilter:{field:{fieldPath:"managerUid"},op:"EQUAL",value:{stringValue:admin.uid}}},orderBy:[{field:{fieldPath:"createdAt"},direction:"DESCENDING"}],limit:500}})});
      const data = await q.json();
      const employees = (Array.isArray(data)?data:[]).filter(x=>x.document).map(x=>({id:x.document.name.split("/").pop(),...decodeDoc(x.document)}))
        .map(({nationalId,...safe})=>safe);
      return json({success:true,employees});
    }
    if (url.pathname === "/api/admin/locations") {
      const admin = await requireAdmin(request,env);
      const token = await serviceToken(env);
      const q = await fetch(FIRESTORE_BASE + ":runQuery", {method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},
        body:JSON.stringify({structuredQuery:{from:[{collectionId:"worker_locations"}],where:{fieldFilter:{field:{fieldPath:"managerUid"},op:"EQUAL",value:{stringValue:admin.uid}}},orderBy:[{field:{fieldPath:"updatedAt"},direction:"DESCENDING"}],limit:300}})});
      const data = await q.json();
      const locations = (Array.isArray(data)?data:[]).filter(x=>x.document).map(x=>decodeDoc(x.document));
      return json({success:true,locations});
    }
    return json({success:false,message:"Endpoint not found"},404);
  } catch (e) {
    return json({success:false,message:e.message || "Server error"},500);
  }
}
export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const headers = cors(origin,env);
    if (request.method === "OPTIONS") return new Response(null,{status:204,headers});
    const response = await route(request,env);
    const outHeaders = new Headers(response.headers);
    for (const [k,v] of Object.entries(headers)) outHeaders.set(k,v);
    return new Response(response.body,{status:response.status,headers:outHeaders});
  }
};
