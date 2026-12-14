export interface Env { DB: D1Database; ASSETS: Fetcher; }
const json = (data: unknown, status = 200) => new Response(JSON.stringify(data), {status, headers: {"content-type":"application/json; charset=utf-8","cache-control":"no-store"}});
const randomId = () => crypto.randomUUID();
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("");
async function hash(value:string) { return hex(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value))); }
const ADMIN_HASH="80136982136ed35b34e8c85738b5dc6adadcbc337d8de068d261aae10a60bcb7";
async function deriveAdminPassword(value:string,salt:string) {
 const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(value),"PBKDF2",false,["deriveBits"]);
 const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:Uint8Array.from(salt.match(/.{2}/g)||[],x=>parseInt(x,16)),iterations:100000,hash:"SHA-256"},key,256);
 return hex(bits);
}
async function verifyAdminPassword(value:string,env:Env) {
 const stored=await env.DB.prepare("SELECT value FROM app_settings WHERE key='admin_password'").first<{value:string}>();
 if(stored?.value) {
  const [salt,digest]=stored.value.split(":");
  if(!salt||!digest)return false;
  return await deriveAdminPassword(value,salt)===digest;
 }
 const candidate=hex(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value)));
 return candidate===ADMIN_HASH;
}
function makeCode(bytes=18) { const a=crypto.getRandomValues(new Uint8Array(bytes)); return [...a].map(x=>x.toString(16).padStart(2,"0")).join("").toUpperCase(); }
function makeInviteCode() { const alphabet="ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; const bytes=crypto.getRandomValues(new Uint8Array(6)); return [...bytes].map(x=>alphabet[x&31]).join(""); }
function normalizeInviteCode(value:string) { return value.trim().toUpperCase().replace(/-/g,""); }
function formatInviteCode(value:string) { return value.length===6 ? value.slice(0,3)+"-"+value.slice(3) : value; }
function cleanName(value:unknown) { return typeof value==="string" ? value.trim().replace(/\s+/g," ") : ""; }
async function body(req:Request) { try { return await req.json() as Record<string,unknown>; } catch { return {}; } }
function shuffled<T>(items:T[]) {
 const out=[...items];
 for(let i=out.length-1;i>0;i--){const j=crypto.getRandomValues(new Uint32Array(1))[0]%(i+1);[out[i],out[j]]=[out[j],out[i]];}
 return out;
}
function completeMatching(givers:string[],receivers:string[]) {
 const receiverToGiver=new Map<string,string>();
 function assign(giver:string,seen:Set<string>):boolean {
  for(const receiver of shuffled(receivers)) {
   if(receiver===giver || seen.has(receiver)) continue;
   seen.add(receiver);
   const previous=receiverToGiver.get(receiver);
   if(!previous || assign(previous,seen)){receiverToGiver.set(receiver,giver);return true;}
  }
  return false;
 }
 for(const giver of shuffled(givers)) if(!assign(giver,new Set())) return null;
 const giverToReceiver=new Map<string,string>();
 for(const [receiver,giver] of receiverToGiver) giverToReceiver.set(giver,receiver);
 return giverToReceiver;
}
async function randomIndex(max:number) {
  const limit = Math.floor(0x100000000/max)*max;
  let x:number;
  do { x=crypto.getRandomValues(new Uint32Array(1))[0]; } while(x>=limit);
  return x%max;
}
export default {
 async fetch(req:Request,env:Env):Promise<Response> {
  const url=new URL(req.url), path=url.pathname, method=req.method;
  if(path.startsWith("/api/")) {
   if(method!=="POST" && !(method==="GET" && path==="/api/status")) return json({error:"지원하지 않는 요청입니다."},405);
   try {
    if(path==="/api/admin/verify" && method==="POST") {
      const data=await body(req), password=typeof data.password==="string"?data.password:"";
      if(!await verifyAdminPassword(password,env)) return json({error:"관리자 비밀번호가 올바르지 않습니다."},403);
      return json({ok:true});
    }
    if(path==="/api/admin/password/change" && method==="POST") {
      const data=await body(req);
      const current=typeof data.current_password==="string"?data.current_password:"";
      const next=typeof data.new_password==="string"?data.new_password:"";
      if(!await verifyAdminPassword(current,env)) return json({error:"현재 관리자 비밀번호가 올바르지 않습니다."},403);
      if(next.length<8 || next.length>128) return json({error:"새 비밀번호는 8~128자로 입력해 주세요."},400);
      if(next===current) return json({error:"현재 비밀번호와 다른 비밀번호를 입력해 주세요."},400);
      const salt=crypto.getRandomValues(new Uint8Array(16));
      const saltHex=hex(salt.buffer);
      const digest=await deriveAdminPassword(next,saltHex);
      await env.DB.prepare("INSERT INTO app_settings(key,value) VALUES('admin_password',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").bind(saltHex+":"+digest).run();
      return json({ok:true,message:"관리자 비밀번호가 변경되었습니다."});
    }
    if(path==="/api/groups" && method==="POST") {
      const data=await body(req);
      if(typeof data.admin_password!=="string" || !await verifyAdminPassword(data.admin_password,env)) return json({error:"관리자 인증이 필요합니다."},403);
      const name=cleanName(data.name);
      if(name.length<2 || name.length>40) return json({error:"모임 이름은 2~40자로 입력해 주세요."},400);
      const groupId=randomId(), organizerCode=makeCode(24);
      let inviteCode="", created=false;
      for(let attempt=0;attempt<5 && !created;attempt++) {
        inviteCode=makeInviteCode();
        try {
          await env.DB.prepare("INSERT INTO anon_groups(id,name,invite_code,organizer_hash) VALUES(?,?,?,?)").bind(groupId,name,inviteCode,await hash(organizerCode)).run();
          created=true;
        } catch(error) { if(attempt===4) throw error; }
      }
      return json({group_id:groupId,name,invite_code:formatInviteCode(inviteCode),organizer_code:organizerCode});
    }
    if(path==="/api/join") {
      const data=await body(req), invite=typeof data.invite_code==="string"?normalizeInviteCode(data.invite_code):"", name=cleanName(data.name);
      if(!/^(?:[A-HJ-NP-Z2-9]{6}|[A-F0-9]{16})$/.test(invite)) return json({error:"초대 코드를 확인해 주세요."},400);
      if(name.length<1 || name.length>24) return json({error:"이름은 1~24자로 입력해 주세요."},400);
      const group=await env.DB.prepare("SELECT id,drawn FROM anon_groups WHERE invite_code=?").bind(invite).first<{id:string,drawn:number}>();
      if(!group) return json({error:"모임을 찾을 수 없습니다. 초대 코드를 확인해 주세요."},404);
      if(group.drawn) return json({error:"이미 추첨이 완료된 모임입니다."},409);
      const participantId=randomId(), personalCode=makeCode(24);
      try {
        await env.DB.prepare("INSERT INTO anon_participants(id,group_id,name,code_hash) VALUES(?,?,?,?)").bind(participantId,group.id,name,await hash(personalCode)).run();
      } catch { return json({error:"같은 이름의 참가자가 이미 있습니다. 이름을 구분해서 입력해 주세요."},409); }
      return json({ok:true,name,personal_code:personalCode});
    }
    if(path==="/api/participants" && method==="POST") {
      const data=await body(req);
      if(typeof data.admin_password!=="string" || !await verifyAdminPassword(data.admin_password,env)) return json({error:"관리자 인증이 필요합니다."},403);
      const invite=typeof data.invite_code==="string"?normalizeInviteCode(data.invite_code):"";
      const organizer=typeof data.organizer_code==="string"?data.organizer_code.trim().toUpperCase():"";
      const group=await env.DB.prepare("SELECT id,name,drawn,organizer_hash FROM anon_groups WHERE invite_code=?").bind(invite).first<{id:string,name:string,drawn:number,organizer_hash:string}>();
      if(!group) return json({error:"모임을 찾을 수 없습니다. 초대 코드를 확인해 주세요."},404);
      if(await hash(organizer)!==group.organizer_hash) return json({error:"모임 관리자 코드가 올바르지 않습니다."},403);
      const {results}=await env.DB.prepare("SELECT id,name FROM anon_participants WHERE group_id=? ORDER BY created_at,id").bind(group.id).all<{id:string,name:string}>();
      return json({name:group.name,drawn:!!group.drawn,participant_count:results.length,participants:results.map(x=>x.name),participant_options:results});
    }
    if(path==="/api/participants/delete" && method==="POST") {
      const data=await body(req);
      if(typeof data.admin_password!=="string" || !await verifyAdminPassword(data.admin_password,env)) return json({error:"관리자 인증이 필요합니다."},403);
      const invite=typeof data.invite_code==="string"?normalizeInviteCode(data.invite_code):"";
      const organizer=typeof data.organizer_code==="string"?data.organizer_code.trim().toUpperCase():"";
      const participantId=typeof data.participant_id==="string"?data.participant_id.trim():"";
      if(!participantId || participantId.length>128) return json({error:"삭제할 참가자를 선택해 주세요."},400);
      const group=await env.DB.prepare("SELECT id,name,drawn,organizer_hash FROM anon_groups WHERE invite_code=?").bind(invite).first<{id:string,name:string,drawn:number,organizer_hash:string}>();
      if(!group) return json({error:"모임을 찾을 수 없습니다. 초대 코드를 확인해 주세요."},404);
      if(await hash(organizer)!==group.organizer_hash) return json({error:"모임 관리자 코드가 올바르지 않습니다."},403);
      if(group.drawn) return json({error:"추첨 완료 후에는 참가자를 삭제할 수 없습니다. 먼저 추첨을 취소해 주세요."},409);
      const participant=await env.DB.prepare("SELECT id,name FROM anon_participants WHERE id=? AND group_id=?").bind(participantId,group.id).first<{id:string,name:string}>();
      if(!participant) return json({error:"해당 참가자를 찾을 수 없습니다."},404);
      await env.DB.prepare("DELETE FROM anon_participants WHERE id=? AND group_id=?").bind(participantId,group.id).run();
      const saved=await env.DB.prepare("SELECT rules_json FROM custom_draw_rules WHERE group_id=?").bind(group.id).first<{rules_json:string}>();
      if(saved?.rules_json) {
        try {
          const parsed=JSON.parse(saved.rules_json);
          if(Array.isArray(parsed)) {
            const remaining=parsed.filter((item)=>item && typeof item==="object" && (item as Record<string,unknown>).giver_id!==participantId && (item as Record<string,unknown>).receiver_id!==participantId);
            await env.DB.prepare("UPDATE custom_draw_rules SET rules_json=?,updated_at=CURRENT_TIMESTAMP WHERE group_id=?").bind(JSON.stringify(remaining),group.id).run();
          }
        } catch {
          return json({error:"참가자는 삭제했지만 저장된 규칙을 정리하지 못했습니다. 규칙 설정을 확인해 주세요."},500);
        }
      }
      const count=await env.DB.prepare("SELECT COUNT(*) AS count FROM anon_participants WHERE group_id=?").bind(group.id).first<{count:number}>();
      return json({message:"참가자를 삭제했습니다.",deleted_name:participant.name,participant_count:count?.count||0});
    }
    if(path==="/api/custom-rules" && method==="POST") {
      const data=await body(req);
      if(typeof data.admin_password!=="string" || !await verifyAdminPassword(data.admin_password,env)) return json({error:"관리자 인증이 필요합니다."},403);
      const invite=typeof data.invite_code==="string"?normalizeInviteCode(data.invite_code):"";
      const organizer=typeof data.organizer_code==="string"?data.organizer_code.trim().toUpperCase():"";
      const group=await env.DB.prepare("SELECT id,organizer_hash FROM anon_groups WHERE invite_code=?").bind(invite).first<{id:string,organizer_hash:string}>();
      if(!group) return json({error:"모임을 찾을 수 없습니다."},404);
      if(await hash(organizer)!==group.organizer_hash) return json({error:"모임 관리자 코드가 올바르지 않습니다."},403);
      if(data.action==="load") {
        const saved=await env.DB.prepare("SELECT rules_json FROM custom_draw_rules WHERE group_id=?").bind(group.id).first<{rules_json:string}>();
        let rules:unknown[]=[];
        if(saved?.rules_json) { try { const parsed=JSON.parse(saved.rules_json); if(Array.isArray(parsed)) rules=parsed; } catch {} }
        return json({rules});
      }
      if(data.action==="save") {
        if(!Array.isArray(data.rules) || data.rules.length>200) return json({error:"저장할 규칙 형식이 올바르지 않습니다."},400);
        const {results}=await env.DB.prepare("SELECT id FROM anon_participants WHERE group_id=?").bind(group.id).all<{id:string}>();
        const allowed=new Set(results.map(p=>p.id)), givers=new Set<string>(), receivers=new Set<string>();
        const rules:{giver_id:string,receiver_id:string}[]=[];
        for(const item of data.rules) {
          if(!item || typeof item!=="object") return json({error:"규칙 형식이 올바르지 않습니다."},400);
          const pair=item as Record<string,unknown>,giver=typeof pair.giver_id==="string"?pair.giver_id:"",receiver=typeof pair.receiver_id==="string"?pair.receiver_id:"";
          if(!allowed.has(giver)||!allowed.has(receiver)||giver===receiver||givers.has(giver)||receivers.has(receiver)) return json({error:"참가자 지정이 중복되었거나 올바르지 않습니다."},400);
          givers.add(giver);receivers.add(receiver);rules.push({giver_id:giver,receiver_id:receiver});
        }
        await env.DB.prepare("INSERT INTO custom_draw_rules(group_id,rules_json,updated_at) VALUES(?,?,CURRENT_TIMESTAMP) ON CONFLICT(group_id) DO UPDATE SET rules_json=excluded.rules_json,updated_at=CURRENT_TIMESTAMP").bind(group.id,JSON.stringify(rules)).run();
        return json({ok:true});
      }
      return json({error:"지원하지 않는 규칙 작업입니다."},400);
    }
    if(path==="/api/draw-results" && method==="POST") {
      const data=await body(req);
      if(typeof data.admin_password!=="string" || !await verifyAdminPassword(data.admin_password,env)) return json({error:"관리자 인증이 필요합니다."},403);
      const invite=typeof data.invite_code==="string"?normalizeInviteCode(data.invite_code):"", organizer=typeof data.organizer_code==="string"?data.organizer_code.trim().toUpperCase():"";
      const group=await env.DB.prepare("SELECT id,name,drawn,organizer_hash FROM anon_groups WHERE invite_code=?").bind(invite).first<{id:string,name:string,drawn:number,organizer_hash:string}>();
      if(!group) return json({error:"모임을 찾을 수 없습니다."},404);
      if(await hash(organizer)!==group.organizer_hash) return json({error:"모임 관리자 코드가 올바르지 않습니다."},403);
      if(!group.drawn) return json({error:"아직 추첨 전입니다."},400);
      const {results}=await env.DB.prepare("SELECT giver.name AS giver, receiver.name AS receiver FROM anon_assignments a JOIN anon_participants giver ON giver.id=a.giver_id JOIN anon_participants receiver ON receiver.id=a.receiver_id WHERE a.group_id=? ORDER BY giver.name COLLATE NOCASE").bind(group.id).all<{giver:string,receiver:string}>();
      return json({name:group.name,results});
    }
    if(path==="/api/draw-custom" && method==="POST") {
      const data=await body(req);
      if(typeof data.admin_password!=="string" || !await verifyAdminPassword(data.admin_password,env)) return json({error:"관리자 인증이 필요합니다."},403);
      const invite=typeof data.invite_code==="string"?normalizeInviteCode(data.invite_code):"", organizer=typeof data.organizer_code==="string"?data.organizer_code.trim().toUpperCase():"";
      const group=await env.DB.prepare("SELECT id,drawn,organizer_hash FROM anon_groups WHERE invite_code=?").bind(invite).first<{id:string,drawn:number,organizer_hash:string}>();
      if(!group) return json({error:"모임을 찾을 수 없습니다."},404);
      if(await hash(organizer)!==group.organizer_hash) return json({error:"모임 관리자 코드가 올바르지 않습니다."},403);
      if(group.drawn) return json({error:"이미 추첨이 완료되었습니다."},409);
      const {results:participants}=await env.DB.prepare("SELECT id FROM anon_participants WHERE group_id=? ORDER BY created_at,id").bind(group.id).all<{id:string}>();
      if(participants.length<2) return json({error:"두 명 이상 참가해야 추첨할 수 있습니다."},400);
      const participantIds=new Set(participants.map(p=>p.id));
      const rawPairs=Array.isArray(data.fixed_pairs)?data.fixed_pairs:[];
      if(rawPairs.length>participants.length) return json({error:"직접 지정한 짝이 참가자 수보다 많습니다."},400);
      const fixedGivers=new Set<string>(),fixedReceivers=new Set<string>();
      const fixed:{giver:string,receiver:string}[]=[];
      for(const raw of rawPairs) {
        if(!raw || typeof raw!=="object") return json({error:"직접 지정한 짝의 형식이 올바르지 않습니다."},400);
        const pair=raw as Record<string,unknown>,giver=typeof pair.giver_id==="string"?pair.giver_id:"",receiver=typeof pair.receiver_id==="string"?pair.receiver_id:"";
        if(!participantIds.has(giver)||!participantIds.has(receiver)) return json({error:"참가자 목록에 없는 사람이 지정되었습니다."},400);
        if(giver===receiver) return json({error:"자기 자신을 마니또로 지정할 수 없습니다."},400);
        if(fixedGivers.has(giver)) return json({error:"보내는 사람은 한 번만 지정할 수 있습니다."},400);
        if(fixedReceivers.has(receiver)) return json({error:"받는 사람은 한 번만 지정할 수 있습니다."},400);
        fixedGivers.add(giver);fixedReceivers.add(receiver);fixed.push({giver,receiver});
      }
      const remainingGivers=[...participantIds].filter(id=>!fixedGivers.has(id));
      const remainingReceivers=[...participantIds].filter(id=>!fixedReceivers.has(id));
      const completed=completeMatching(remainingGivers,remainingReceivers);
      if(!completed) return json({error:"지정한 짝과 함께 자기 자신 배정 없이 나머지 참가자를 배정할 수 없습니다. 직접 지정한 짝을 변경해 주세요."},400);
      const pairs=[...fixed,...[...completed].map(([giver,receiver])=>({giver,receiver}))];
      if(pairs.length!==participants.length) return json({error:"모든 참가자의 배정을 완성하지 못했습니다."},400);
      const statements=[
        ...pairs.map(pair=>env.DB.prepare("INSERT INTO anon_assignments(group_id,giver_id,receiver_id) VALUES(?,?,?)").bind(group.id,pair.giver,pair.receiver)),
        env.DB.prepare("UPDATE anon_groups SET drawn=1 WHERE id=? AND drawn=0").bind(group.id)
      ];
      try { await env.DB.batch(statements); } catch { return json({error:"추첨 처리에 실패했습니다. 새로고침한 뒤 상태를 확인해 주세요."},409); }
      return json({ok:true,message:"직접 지정한 짝을 반영해 나머지 참가자 자동 추첨까지 완료했습니다.",fixed_count:fixed.length,automatic_count:remainingGivers.length});
    }
    if(path==="/api/draw-cancel" && method==="POST") {
      const data=await body(req);
      if(typeof data.admin_password!=="string" || !await verifyAdminPassword(data.admin_password,env)) return json({error:"관리자 인증이 필요합니다."},403);
      const invite=typeof data.invite_code==="string"?normalizeInviteCode(data.invite_code):"", organizer=typeof data.organizer_code==="string"?data.organizer_code.trim().toUpperCase():"";
      const group=await env.DB.prepare("SELECT id,drawn,organizer_hash FROM anon_groups WHERE invite_code=?").bind(invite).first<{id:string,drawn:number,organizer_hash:string}>();
      if(!group) return json({error:"모임을 찾을 수 없습니다."},404);
      if(await hash(organizer)!==group.organizer_hash) return json({error:"모임 관리자 코드가 올바르지 않습니다."},403);
      if(!group.drawn) return json({error:"아직 취소할 추첨 결과가 없습니다."},409);
      try {
        await env.DB.batch([
          env.DB.prepare("DELETE FROM anon_assignments WHERE group_id=?").bind(group.id),
          env.DB.prepare("UPDATE anon_groups SET drawn=0 WHERE id=? AND drawn=1").bind(group.id)
        ]);
      } catch {
        return json({error:"추첨 취소에 실패했습니다. 새로고침한 뒤 상태를 확인해 주세요."},409);
      }
      return json({ok:true,message:"추첨이 취소되었습니다. 참가자 명단과 개인 코드는 유지되며, 다시 추첨할 수 있습니다."});
    }
    if(path==="/api/draw") {
      const data=await body(req);
      if(typeof data.admin_password!=="string" || !await verifyAdminPassword(data.admin_password,env)) return json({error:"관리자 인증이 필요합니다."},403);
      const invite=typeof data.invite_code==="string"?normalizeInviteCode(data.invite_code):"", organizer=typeof data.organizer_code==="string"?data.organizer_code.trim().toUpperCase():"";
      const group=await env.DB.prepare("SELECT id,drawn,organizer_hash FROM anon_groups WHERE invite_code=?").bind(invite).first<{id:string,drawn:number,organizer_hash:string}>();
      if(!group) return json({error:"모임을 찾을 수 없습니다."},404);
      if(await hash(organizer)!==group.organizer_hash) return json({error:"모임 관리자 코드가 올바르지 않습니다."},403);
      if(group.drawn) return json({error:"이미 추첨이 완료되었습니다."},409);
      const {results}=await env.DB.prepare("SELECT id FROM anon_participants WHERE group_id=? ORDER BY created_at,id").bind(group.id).all<{id:string}>();
      if(results.length<2) return json({error:"두 명 이상 참가해야 추첨할 수 있습니다."},400);
      const participantIds=results.map(x=>x.id), participantSet=new Set(participantIds);
      const saved=await env.DB.prepare("SELECT rules_json FROM custom_draw_rules WHERE group_id=?").bind(group.id).first<{rules_json:string}>();
      let fixed:{giver:string,receiver:string}[]=[];
      if(saved?.rules_json) {
        let raw:unknown;
        try { raw=JSON.parse(saved.rules_json); } catch { return json({error:"저장된 규칙을 읽을 수 없습니다. 규칙 설정을 다시 저장해 주세요."},409); }
        if(!Array.isArray(raw)) return json({error:"저장된 규칙 형식이 올바르지 않습니다."},409);
        const fixedGivers=new Set<string>(),fixedReceivers=new Set<string>();
        for(const item of raw) {
          if(!item || typeof item!=="object") return json({error:"저장된 규칙 형식이 올바르지 않습니다."},409);
          const pair=item as Record<string,unknown>,giver=typeof pair.giver_id==="string"?pair.giver_id:"",receiver=typeof pair.receiver_id==="string"?pair.receiver_id:"";
          if(!participantSet.has(giver)||!participantSet.has(receiver)||giver===receiver||fixedGivers.has(giver)||fixedReceivers.has(receiver)) return json({error:"저장된 규칙이 현재 참가자 명단과 맞지 않습니다. 규칙 설정을 확인해 주세요."},409);
          fixedGivers.add(giver);fixedReceivers.add(receiver);fixed.push({giver,receiver});
        }
      }
      let pairs:{giver:string,receiver:string}[];
      if(fixed.length) {
        const fixedGivers=new Set(fixed.map(x=>x.giver)),fixedReceivers=new Set(fixed.map(x=>x.receiver));
        const completed=completeMatching(participantIds.filter(id=>!fixedGivers.has(id)),participantIds.filter(id=>!fixedReceivers.has(id)));
        if(!completed) return json({error:"저장된 규칙을 반영해 나머지 참가자를 배정할 수 없습니다. 규칙을 변경해 주세요."},400);
        pairs=[...fixed,...[...completed].map(([giver,receiver])=>({giver,receiver}))];
      } else {
        const givers=[...participantIds],receivers=[...participantIds];
        for(let i=receivers.length-1;i>0;i--){const j=await randomIndex(i);[receivers[i],receivers[j]]=[receivers[j],receivers[i]];}
        pairs=givers.map((giver,i)=>({giver,receiver:receivers[i]}));
      }
      const statements=[
        ...pairs.map(pair=>env.DB.prepare("INSERT INTO anon_assignments(group_id,giver_id,receiver_id) VALUES(?,?,?)").bind(group.id,pair.giver,pair.receiver)),
        env.DB.prepare("UPDATE anon_groups SET drawn=1 WHERE id=? AND drawn=0").bind(group.id)
      ];
      try { await env.DB.batch(statements); } catch { return json({error:"추첨 처리에 실패했습니다. 새로고침한 뒤 상태를 확인해 주세요."},409); }
      return json({ok:true});
    }
    if(path==="/api/result") {
      const data=await body(req), invite=typeof data.invite_code==="string"?normalizeInviteCode(data.invite_code):"", personal=typeof data.personal_code==="string"?data.personal_code.trim().toUpperCase():"";
      const group=await env.DB.prepare("SELECT id,drawn FROM anon_groups WHERE invite_code=?").bind(invite).first<{id:string,drawn:number}>();
      if(!group) return json({error:"모임을 찾을 수 없습니다."},404);
      if(!group.drawn) return json({error:"아직 추첨 전입니다."},400);
      const participant=await env.DB.prepare("SELECT id FROM anon_participants WHERE group_id=? AND code_hash=?").bind(group.id,await hash(personal)).first<{id:string}>();
      if(!participant) return json({error:"개인 코드가 올바르지 않습니다."},403);
      const result=await env.DB.prepare("SELECT p.name AS receiver FROM anon_assignments a JOIN anon_participants p ON p.id=a.receiver_id WHERE a.group_id=? AND a.giver_id=?").bind(group.id,participant.id).first<{receiver:string}>();
      if(!result) return json({error:"결과를 찾을 수 없습니다."},404);
      return json(result);
    }
    if(path==="/api/groups/organizer-code/reset" && method==="POST") {
      const data=await body(req);
      if(typeof data.admin_password!=="string" || !await verifyAdminPassword(data.admin_password,env)) return json({error:"관리자 인증이 필요합니다."},403);
      const invite=typeof data.invite_code==="string"?normalizeInviteCode(data.invite_code):"";
      if(!/^(?:[A-HJ-NP-Z2-9]{6}|[A-F0-9]{16})$/.test(invite)) return json({error:"모임 초대 코드를 확인해 주세요."},400);
      const group=await env.DB.prepare("SELECT id FROM anon_groups WHERE invite_code=?").bind(invite).first<{id:string}>();
      if(!group) return json({error:"모임을 찾을 수 없습니다."},404);
      const organizerCode=makeCode(24);
      await env.DB.prepare("UPDATE anon_groups SET organizer_hash=? WHERE id=?").bind(await hash(organizerCode),group.id).run();
      return json({ok:true,organizer_code:organizerCode,message:"새 모임 관리자 코드가 발급되었습니다. 기존 관리자 코드는 더 이상 사용할 수 없습니다."});
    }
    if(path==="/api/groups/delete" && method==="POST") {
      const data=await body(req);
      if(typeof data.admin_password!=="string" || !await verifyAdminPassword(data.admin_password,env)) return json({error:"관리자 인증이 필요합니다."},403);
      const invite=typeof data.invite_code==="string"?normalizeInviteCode(data.invite_code):"";
      if(!/^(?:[A-HJ-NP-Z2-9]{6}|[A-F0-9]{16})$/.test(invite)) return json({error:"삭제할 모임의 참가 코드를 확인해 주세요.",error_code:"INVALID_INVITE_CODE"},400);
      const group=await env.DB.prepare("SELECT id,name FROM anon_groups WHERE invite_code=?").bind(invite).first<{id:string,name:string}>();
      if(!group) return json({error:"삭제할 모임을 찾을 수 없습니다."},404);
      await env.DB.batch([
        env.DB.prepare("DELETE FROM anon_assignments WHERE group_id=?").bind(group.id),
        env.DB.prepare("DELETE FROM anon_participants WHERE group_id=?").bind(group.id),
        env.DB.prepare("DELETE FROM anon_groups WHERE id=?").bind(group.id)
      ]);
      return json({ok:true,name:group.name});
    }
    if(path==="/api/groups/history" && method==="POST") {
      const data=await body(req);
      if(typeof data.admin_password!=="string" || !await verifyAdminPassword(data.admin_password,env)) return json({error:"관리자 인증이 필요합니다."},403);
      const {results}=await env.DB.prepare("SELECT g.id,g.name,g.invite_code,g.drawn,g.created_at,(SELECT COUNT(*) FROM anon_participants p WHERE p.group_id=g.id) AS participant_count,(SELECT COUNT(*) FROM anon_assignments a WHERE a.group_id=g.id) AS assignment_count FROM anon_groups g ORDER BY g.created_at DESC,g.rowid DESC").all<{id:string,name:string,invite_code:string,drawn:number,created_at:string,participant_count:number,assignment_count:number}>();
      return json({groups:results.map(g=>({...g,invite_code:formatInviteCode(g.invite_code),drawn:!!g.drawn}))});
    }
    if(path==="/api/status" && method==="GET") {
      const invite=normalizeInviteCode(url.searchParams.get("invite_code")||"");
      const group=await env.DB.prepare("SELECT id,name,drawn,(SELECT COUNT(*) FROM anon_participants p WHERE p.group_id=anon_groups.id) AS participant_count FROM anon_groups WHERE invite_code=?").bind(invite).first();
      if(!group) return json({error:"모임을 찾을 수 없습니다."},404);
      return json(group);
    }
    return json({error:"요청을 찾을 수 없습니다."},404);
   } catch (error) {
     console.error("API 처리 오류:", path, error);
     const err=error as {code?:unknown,message?:unknown};
     const errorCode=typeof err?.code==="string" && err.code ? err.code : "INTERNAL_SERVER_ERROR";
     const errorDetail=typeof err?.message==="string" ? err.message : String(error);
     return json({error:"서버 처리 중 오류가 발생했습니다.",error_code:errorCode,error_detail:errorDetail},500);
    }
  }
  return env.ASSETS.fetch(req);
 }
};