import { useState, useCallback, useEffect } from "react";
import { api, type HealthDTO } from "./api";
import { PageBar, PageHeader } from "./Shell";
import { useStream } from "./useStream";
import "./soc.css";
import { Overview, Activity, History, local, type Insights } from "./SOCInsights";

type Guest = { Name:string; VMID:number; Cluster:string; Node:string; Type:string; Status:string; CPU:number|null; Mem:number|null; MaxMem:number|null; At:string };
type Agent = { id:string; name:string; status:string; lastKeepAlive?:string };
import { Operations, type Extra } from "./Operations";
export type Snapshot = Insights & Extra & { version:string; enabled:boolean; guests:Guest[]; wazuh?:{at:number;error?:string;agents:Agent[]}; update?:{at:number;message:string;busy:boolean} };
const age = (at:string) => Math.max(0, Math.floor((Date.now()-Date.parse(at))/60000));
function Meter({value, label, warn=80, high=90}:{value?:number;label:string;warn?:number;high?:number}){
 const c=value==null?"#8192a8":value>=high?"#ef7180":value>=warn?"#efbd59":"#38bfaf";
 return <div><div className="soc-label">{label}<strong style={{color:c}}>{value==null?"Unknown":value.toFixed(1)+"%"}</strong></div>
 <div className="soc-track"><div style={{background:c,width:Math.max(0,Math.min(100,value??0))+"%"}}/></div></div>;
}
export function SOCPage({onLoggedOut}:{onLoggedOut:()=>void}){
 const [snap,setSnap]=useState<Snapshot>();
 const [health,setHealth]=useState<HealthDTO[]>([]);
 const [err,setErr]=useState("");
 const [tab,choose]=useState(location.hash.includes("device=")?"Devices":"Overview");
 const [full,setFull]=useState(false);
 const switchTab=(v:string)=>{choose(v);setFull(v==="Wallboard")};
 const load=useCallback(async()=>{
 try{
 const res=await fetch("/api/soc",{cache:"no-store"});
 if(res.status===401){onLoggedOut();return}
 if(!res.ok)throw Error("SOC requires a password session.");
 const data:Snapshot=await res.json();
 const h=await api.health();
 setHealth(h.items);setSnap(data);setErr("");
 }catch(e){setErr(String(e))}
 },[onLoggedOut]);
 useEffect(()=>{void load();const timer=setInterval(load,30000);return ()=>clearInterval(timer)},[load]);
 const stream=useStream({onCycle:load,onEvents:()=>undefined,onError:()=>undefined});
 const w=snap?.wazuh;
 const status=!w?"Manager not configured":Date.now()/1000-w.at>180?"Stale data":w.error;
 const agents=status?[]:w?.agents??[];
 const offline=agents.filter(a=>a.status==="disconnected");
 const guests=snap?.guests??[];
 const disks=health.filter(h=>h.kind==="filesystem" && h.detail?.vmid!=null);
 const warnings=disks.filter(h=>age(h.read_at)<35 && (h.status==="warning"||h.status==="degraded"||(h.used_pct??0)>=80));
 return <div className="page"><PageBar stream={stream} current="soc"/><main className={"page-body soc"+(full?" op-wall":"")}>
 <PageHeader title={full?"Operations wallboard":"Operations"} sub="Network · Security · Infrastructure">
 {full?<button onClick={()=>switchTab("Overview")}>Exit wallboard</button>:<a href="#/map">Network map</a>}<button onClick={load}>Refresh</button></PageHeader>
 {!full&&<nav className="op-tabs" aria-label="Operations">{["Overview","Network","Security","Infrastructure","Devices","Wallboard"].map(v=><button key={v} aria-pressed={tab===v} onClick={()=>switchTab(v)}>{v}</button>)}</nav>}
 {err && <p role="alert" className="error">{err}</p>}
 {snap && !err && <>
 {(tab==="Overview"||full)&&<>
 <div className="soc-grid">
 {[[guests.filter(g=>g.Status==="running"&&age(g.At)<15).length+" / "+guests.length,"Running · fresh samples"],[warnings.length+" / "+disks.filter(h=>h.used_pct!=null && age(h.read_at)<35).length,"Disk warnings / measured"],[status?"—":offline.length+" / "+agents.length,"Disconnected / enrolled"]].map(([n,l])=><section className="card" key={l}><small>{l}</small><div className="soc-num">{n}</div></section>)}
 </div>
 <Overview s={snap} guests={guests.map(g=>g.Status==="running"&&age(g.At)<15)} agents={agents.map(a=>a.status==="active")} disks={disks} manager={!status}/>
 </>}
 <Operations s={snap} tab={tab} health={health}/>
 {(tab==="Infrastructure"||full)&&<><h2>Guest resources</h2>
 {!guests.length && <p>Waiting for a Proxmox inventory scan.</p>}
 <div className="soc-grid">{guests.map(g=>{
 const live=g.Status==="running"&&age(g.At)<15;
 const fs=disks.filter(h=>Number(h.detail?.vmid)===g.VMID && h.detail?.node===g.Node && !guests.some(x=>x.Cluster!==g.Cluster&&x.Node===g.Node&&x.VMID===g.VMID));
 const diskRow=(d:HealthDTO)=><Meter key={d.name} label={d.name+" · "+age(d.read_at)+" min ago"} value={age(d.read_at)<35?d.used_pct:undefined}/>;
 const other=fs.filter(d=>d.name!=="/"&&d.used_pct!=null);
 return <section className="card" key={g.Cluster+":"+g.VMID}>
 <div className="soc-label"><b>{g.Name||g.VMID}</b><span>{age(g.At)>=15?"Stale":g.Status}</span></div>
 <small>{g.Cluster} / {g.Node} · {g.Type} {g.VMID} · {age(g.At)} min ago</small>
 {live && <><Meter label="CPU" value={g.CPU==null?undefined:g.CPU*100}/>
 <Meter label={g.MaxMem?"RAM · "+(g.MaxMem/1073741824).toFixed(1)+" GiB total":"RAM"} value={g.MaxMem && g.Mem!=null?100*g.Mem/g.MaxMem:undefined}/>
 {fs.filter(d=>d.name==="/").map(diskRow)}
 {other.length>0&&<details><summary>Other file systems ({other.length})</summary>{other.map(diskRow)}</details>}
 <Advice s={snap} id={g.Cluster+"/"+g.VMID}/><History s={snap} id={g.Cluster+"/"+g.VMID} fs={fs}/>
 {(!fs.length||fs.some(d=>d.used_pct==null||age(d.read_at)>=35))&&<p><a href="#/health/space">Disk unknown · check guest agent and health</a></p>}</>}
 </section>})}</div>
 </>}
 {(tab==="Security"||full)&&<><h2>Wazuh agents</h2>
 <section className="card">
 {status||(!agents.length?"No enrolled agents":null)}
 {[...agents].sort((a,b)=>Number(a.status==="active")-Number(b.status==="active")).map(a=><div key={a.id} className="soc-agent"><span>{a.id} · {a.name}</span><small>{a.lastKeepAlive?local(a.lastKeepAlive):'-'}</small><strong style={{color:a.status==="active"?"#38bfaf":"#efbd59"}}>{a.status}</strong></div>)}
 </section>{!full&&<Activity s={snap}/>}</>}</>}
 </main></div>
}

function Advice({s,id}:{s:Snapshot;id:string}){
 const hints:string[]=[];
 for(const metric of ["cpu","ram"]){
 const p=(s.series?.[metric+"/"+id]??[]).filter(v=>v.At>Date.now()/1000-86400);
 if(p.length<100||p.at(-1)!.At-p[0]!.At<20*3600||Date.now()/1000-p.at(-1)!.At>900)continue;
 const peak=p.map(v=>v.Value).sort((a,b)=>a-b)[Math.floor(p.length*.95)]!;
 if(peak>=90||peak<20)hints.push(metric.toUpperCase()+" p95 "+peak.toFixed(1)+"% · "+(peak>=90?"Review capacity and sustained load":"Review allocation before downsizing"))
 }
 return <>{hints.map(x=><p key={x}>{x}</p>)}</>
}
