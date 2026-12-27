import { useState,useEffect } from "react";
import type { Snapshot } from "./SOCPage";
export function LabUpdate(){
 const [snap,setSnap]=useState<Snapshot>(),[pending,setPending]=useState(0),[notice,setNotice]=useState(""),[err,setErr]=useState("");
 useEffect(()=>{let live=true;async function poll(){
 if(pending&&Date.now()/1000-pending>240){setPending(0);setNotice("Check the updater service.");return}
 try{const r=await fetch("/api/soc/status",{cache:"no-store"});if(!r.ok)throw Error();
 const d:Snapshot=await r.json();if(!live)return;setSnap(d);setErr("");
 if(pending&&d.update&&d.update.at>=pending&&!d.update.busy)setPending(0)
 }catch{if(live)setErr(pending?"Waiting for restart…":"Updater unavailable")}}
 void poll();const timer=setInterval(poll,pending?4000:60000);return()=>{live=false;clearInterval(timer)}},[pending]);
 async function update(){
 setNotice("");setPending(Math.floor(Date.now()/1000));
 try{const r=await fetch("/api/soc/update",{method:"POST",headers:{"X-Lab-Action":"update","Content-Type":"application/json"},body:"{}"});
 if(!r.ok)throw Error()}catch{setPending(0);setNotice("Update request failed. Check the lab helper.")}
 }
 return <div className="soc"> <section className="card"><div className="soc-label"><b>Rackward · {snap?.version}</b><button disabled={!snap?.enabled||!!pending||!!snap?.update?.busy||!!err} onClick={update}>{pending?"Updating…":"Update from GitHub"}</button></div>
 <small>{err||notice||snap?.update?.message||(snap?.enabled?"a22tech/rackward · feature/snmp-vlan-openwrt":"Install the lab helper and configure GitHub access.")}</small></section>
</div>
}
