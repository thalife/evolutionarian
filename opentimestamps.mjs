#!/usr/bin/env node
// Free OpenTimestamps calendar submission (dependency-free).
// Usage: node opentimestamps.mjs stamp <file>
// SHA-256s the file, submits digest to public OTS calendars, saves
// <file>.ots.json with calendar responses (base64). Calendar proofs are
// pending until aggregated into Bitcoin; upgrade/verify with the official
// OpenTimestamps client. This is not a substitute for ots verify.
import { readFile, writeFile } from "node:fs/promises";
const file=process.argv[3];
if(process.argv[2]!=="stamp"||!file){console.error("usage: node opentimestamps.mjs stamp <file>");process.exit(2);}
const data=await readFile(file);
const digest=new Uint8Array(await crypto.subtle.digest("SHA-256",data));
const hex=[...digest].map(b=>b.toString(16).padStart(2,"0")).join("");
const calendars=["https://a.pool.opentimestamps.org","https://b.pool.opentimestamps.org","https://a.pool.eternitywall.com"];
const results=[];
for(const c of calendars){
 try{const r=await fetch(c+"/digest",{method:"POST",headers:{"content-type":"application/octet-stream",accept:"application/vnd.opentimestamps.v1"},body:digest});
  const buf=Buffer.from(await r.arrayBuffer());
  results.push({calendar:c,status:r.status,response_base64:buf.toString("base64")});
 }catch(e){results.push({calendar:c,error:String(e)});}
}
const ok=results.some(r=>r.status===200);
await writeFile(file+".ots.json",JSON.stringify({file,sha256:hex,submitted_at:new Date().toISOString(),calendars:results,note:"Pending calendar aggregation into Bitcoin; upgrade/verify with official OpenTimestamps client."},null,2)+"\n");
console.log(ok?"submitted":"failed",hex,file+".ots.json");
process.exit(ok?0:1);
