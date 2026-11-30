export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
}
const json = (data: unknown, status = 200) => new Response(JSON.stringify(data), {status, headers: {"content-type":"application/json; charset=utf-8"}});
const id = () => crypto.randomUUID();
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("");
async function digest(s:string) { return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))); }
async function passwordHash(password:string, salt:string) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({name:"PBKDF2",salt:new TextEncoder().encode(salt),iterations:210000,hash:"SHA-256"},key,256));
}
async function currentUser(req:Request, env:Env) {
  const token = req.headers.get("Cookie")?.split(";").map(x=>x.trim()).find(x=>x.startsWith("manito_session="))?.slice(15);
  if (!token) return null;
  return await env.DB.prepare("SELECT users.id, users.username FROM sessions JOIN users ON users.id=sessions.user_id WHERE token_hash=? AND expires_at>?").bind(await digest(token),Date.now()).first<{id:string,username:string}>();
}
function cookie(token:string) { return "manito_session="+token+"; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800"; }
export default {
 async fetch(req:Request,env:Env):Promise<Response> {
  const url=new URL(req.url), path=url.pathname, method=req.method;
  if(path.startsWith("/api/")) {
   try {
    if(path==="/api/register" && method==="POST") {
      const {username,password}=await req.json() as any;
      if(typeof username!=="string"||username.trim().length<2||username.length>24||typeof password!=="string"||password.length<8||password.length>128) return json({error:"아이디는 2~24자, 비밀번호는 8자 이상이어야 합니다."},400);
      const uid=id(), salt=id(), hash=salt+":"+await passwordHash(password,salt);
      try { await env.DB.prepare("INSERT INTO users(id,username,password_hash) VALUES(?,?,?)").bind(uid,username.trim(),hash).run(); } catch { return json({error:"이미 사용 중인 아이디입니다."},409); }
      const token=id(); await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(await digest(token),uid,Date.now()+604800000).run();
      return new Response(JSON.stringify({id:uid,username:username.trim()}),{headers:{"content-type":"application/json","set-cookie":cookie(token)}});
    }
    if(path==="/api/login" && method==="POST") {
      const {username,password}=await req.json() as any;
      const user=await env.DB.prepare("SELECT * FROM users WHERE username=?").bind(username).first<any>();
      if(!user) return json({error:"아이디 또는 비밀번호를 확인해 주세요."},401);
      const [salt,stored]=user.password_hash.split(":");
      if(await passwordHash(password,salt)!==stored) return json({error:"아이디 또는 비밀번호를 확인해 주세요."},401);
      const token=id(); await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(await digest(token),user.id,Date.now()+604800000).run();
      return new Response(JSON.stringify({id:user.id,username:user.username}),{headers:{"content-type":"application/json","set-cookie":cookie(token)}});
    }
    const me=await currentUser(req,env); if(!me) return json({error:"로그인이 필요합니다."},401);
    if(path==="/api/me") return json(me);
    if(path==="/api/logout" && method==="POST") {
      const token=req.headers.get("Cookie")?.split(";").map(x=>x.trim()).find(x=>x.startsWith("manito_session="))?.slice(15);
      if(token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await digest(token)).run();
      return new Response(JSON.stringify({ok:true}),{headers:{"content-type":"application/json","set-cookie":"manito_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"}});
    }
    if(path==="/api/groups" && method==="GET") {
      const {results}=await env.DB.prepare("SELECT g.id,g.name,g.invite_code,g.drawn,g.owner_id,(SELECT COUNT(*) FROM group_members m WHERE m.group_id=g.id) AS member_count FROM groups g JOIN group_members gm ON gm.group_id=g.id WHERE gm.user_id=? ORDER BY g.created_at DESC").bind(me.id).all();
      return json(results);
    }
    if(path==="/api/groups" && method==="POST") {
      const {name}=await req.json() as any; if(typeof name!=="string"||!name.trim()||name.length>50) return json({error:"모임 이름을 입력해 주세요."},400);
      const gid=id(), code=crypto.randomUUID().replace(/-/g,"").slice(0,8).toUpperCase();
      await env.DB.batch([env.DB.prepare("INSERT INTO groups(id,name,invite_code,owner_id) VALUES(?,?,?,?)").bind(gid,name.trim(),code,me.id),env.DB.prepare("INSERT INTO group_members(group_id,user_id) VALUES(?,?)").bind(gid,me.id)]);
      return json({id:gid,name:name.trim(),invite_code:code});
    }
    if(path==="/api/join" && method==="POST") {
      const {invite_code}=await req.json() as any; const g=await env.DB.prepare("SELECT id,drawn FROM groups WHERE invite_code=?").bind(String(invite_code||"").toUpperCase()).first<any>();
      if(!g) return json({error:"초대 코드를 찾을 수 없습니다."},404); if(g.drawn) return json({error:"추첨이 완료된 모임에는 참가할 수 없습니다."},400);
      await env.DB.prepare("INSERT OR IGNORE INTO group_members(group_id,user_id) VALUES(?,?)").bind(g.id,me.id).run(); return json({ok:true});
    }
    const match=path.match(/^\/api\/groups\/([^/]+)\/(draw|result|members)$/);
    if(match) {
      const [,gid,action]=match; const member=await env.DB.prepare("SELECT 1 FROM group_members WHERE group_id=? AND user_id=?").bind(gid,me.id).first();
      if(!member) return json({error:"모임 참가자만 이용할 수 있습니다."},403);
      const group=await env.DB.prepare("SELECT * FROM groups WHERE id=?").bind(gid).first<any>(); if(!group) return json({error:"모임을 찾을 수 없습니다."},404);
      if(action==="members") { const {results}=await env.DB.prepare("SELECT u.username FROM group_members m JOIN users u ON u.id=m.user_id WHERE m.group_id=? ORDER BY u.username").bind(gid).all(); return json(results); }
      if(action==="draw" && method==="POST") {
        if(group.owner_id!==me.id) return json({error:"모임 생성자만 추첨할 수 있습니다."},403);
        if(group.drawn) return json({error:"이미 추첨이 완료되었습니다."},409);
        const {results}=await env.DB.prepare("SELECT user_id FROM group_members WHERE group_id=?").bind(gid).all<{user_id:string}>();
        if(results.length<2) return json({error:"두 명 이상 참가해야 추첨할 수 있습니다."},400);
        const givers=results.map(x=>x.user_id), receivers=[...givers];
        for(let i=receivers.length-1;i>0;i--){const j=crypto.getRandomValues(new Uint32Array(1))[0]%(i+1);[receivers[i],receivers[j]]=[receivers[j],receivers[i]];}
        if(receivers.every((x,i)=>x===givers[i])) receivers.push(receivers.shift()!);
        const statements=[...givers.map((giver,i)=>env.DB.prepare("INSERT INTO assignments(group_id,giver_id,receiver_id) VALUES(?,?,?)").bind(gid,giver,receivers[i])),env.DB.prepare("UPDATE groups SET drawn=1 WHERE id=? AND drawn=0").bind(gid)];
        try { await env.DB.batch(statements); } catch { return json({error:"추첨 처리에 실패했습니다. 다시 시도해 주세요."},409); }
        return json({ok:true});
      }
      if(action==="result") {
        if(!group.drawn) return json({error:"아직 추첨 전입니다."},400);
        const result=await env.DB.prepare("SELECT u.username AS receiver FROM assignments a JOIN users u ON u.id=a.receiver_id WHERE a.group_id=? AND a.giver_id=?").bind(gid,me.id).first();
        return json(result);
      }
    }
    return json({error:"요청을 찾을 수 없습니다."},404);
   } catch { return json({error:"서버 오류가 발생했습니다."},500); }
  }
  return env.ASSETS.fetch(req);
 }
};