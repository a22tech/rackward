import { useState } from "react";
import type { HealthDTO } from "./api";

type Point={At:number;Value:number};
type Sensor={At:number;Running?:boolean;Drops?:number;Packets?:number;LogBytes?:number;Alerts?:number;Findings?:number;Levels?:Record<string,number>;Error?:string};
export type Insights={series?:Record<string,Point[]>;days?:Record<string,number>;feed?:{At:number;Text:string}[];ids?:Sensor;index?:Sensor;channels?:string[];waiting?:number;last?:number};
export const local=(ts:number|string)=>new Date(typeof ts==="number"?ts*1000:ts).toLocaleString("en-GB",{timeZone:"Europe/Stockholm"});
const num=(n?:number)=>n==null?"—":n.toLocaleString("en-GB");
const recent=(at?:number)=>!!at && Date.now()/1000-at<180;
const diskKey=(d:HealthDTO)=>"disk/"+d.device_id+"/"+d.name;

export function Overview({s,guests,agents,disks,manager}:{s:Insights;guests:boolean[];agents:boolean[];disks:HealthDTO[];manager:boolean}){
 const ids=recent(s.ids?.At)?s.ids:undefined;
 const ix=recent(s.index?.At)?s.index:undefined;
 const fs=disks.filter(d=>d.used_pct!=null && Date.now()-Date.parse(d.read_at)<2100000);
 const tests=[...guests,...agents,manager,...fs.map(d=>d.used_pct!<80),...(ids?.Running==null?[]:[ids.Running])];
 const score=Math.round(100*tests.filter(Boolean).length/tests.length);
 const old=s.series?.logs?.find(p=>p.At>Date.now()/1000-86400);
 const delta=old && ids?.LogBytes!=null && ids.At-old.At>82800?(ids.LogBytes-old.Value)/1073741824:null;
 return <>
 <div className="soc-grid">
 <section className="card"><small>SOC HEALTH · operations</small>
 <div className="soc-num" style={{color:score===100?"#38bfaf":"#efbd59"}}>{score} / 100</div>
 <details><summary>{tests.filter(Boolean).length} of {tests.length} checks passed</summary>
 Checks running guests, connected agents, the Wazuh API, file systems below 80% usage and Suricata when available. Missing disk and sensor readings are excluded. This score measures availability, not security.</details>
 {!recent(s.last)&&<p role="alert">The background check is missing or out of date.</p>}
 </section>
 <section className="card"><small>SURICATA · {ids?local(ids.At):"no recent sample"}</small>
 <div className="soc-num">{ids?.Running==null?"—":ids.Running?"Running":"Stopped"}</div>
 <div>Kernel drops <b>{num(ids?.Drops)}</b> · packets <b>{num(ids?.Packets)}</b></div>
 <small>Counters since startup · logs {ids?.LogBytes==null?"—":(ids.LogBytes/1073741824).toFixed(2)+" GiB"}{delta!=null?" · "+(delta>=0?"+":"")+delta.toFixed(2)+" GiB/day":""}</small>
 {ids?.Error&&<p>{ids.Error}</p>}</section>
 <section className="card"><small>WAZUH · last 24 hours</small>
 <div className="soc-num">{num(ix?.Alerts)} alerts</div>
 <div>{num(ix?.Findings)} rule findings</div>
 {Object.entries(ix?.Levels??{}).map(([k,v])=><span className="soc-tag" key={k}>{k} {num(v)}</span>)}
 <small>{ix?.Error|| (ix?local(ix.At):"No recent indexer sample")}</small></section>
 </div>
 {fs.filter(d=>d.used_pct!>=80).map(d=><div role="alert" key={diskKey(d)} className="soc-warning">{d.used_pct!>=90?"Critical":"Warning"} · {d.device_name} {d.name} · {d.used_pct!.toFixed(1)} %</div>)}
 </>
}
function Plot({points,label,hours}:{points:Point[];label:string;hours:number}){
 const end=Date.now()/1000,span=hours*3600;
 const p=points.filter(v=>v.At>end-span);
 if(p.length<2)return <small>{label} · collecting samples</small>;
 const line=p.map((v,i)=>(i===0||v.At-p[i-1]!.At>2100?"M":"L")+((v.At-end+span)/span*300).toFixed(2)+","+(48-Math.min(100,v.Value)*.46).toFixed(2)).join(" ");
 return <div><small>{label} · max {Math.max(...p.map(v=>v.Value)).toFixed(1)} %</small>
 <svg viewBox="0 0 300 50" width="100%" role="img" aria-label={label+" as a percentage"}>
 <path d="M0 2H300 M0 25H300 M0 48H300" stroke="#8595ac38"/>
 <path d={line} stroke="#52c6bc" strokeWidth="1.8" fill="none"/></svg>
 <small>{local(p[0]!.At)} → {local(p[p.length-1]!.At)}</small></div>
}
export function History({s,id,fs}:{s:Insights;id:string;fs:HealthDTO[]}){
 const [hours,set]=useState(24);
 const root=fs.find(d=>d.name==="/");
 const days=root?s.days?.[diskKey(root)]:undefined;
 const lines=[["CPU","cpu/"+id],["RAM","ram/"+id],...fs.map(d=>[d.name,diskKey(d)])];
 return <>{root && <p><small>{days==null?"Root disk forecast needs at least 24 hours of growth":"Root disk full in about "+(days<1?"<1":Math.round(days))+" days"}</small></p>}
 <details><summary>History & forecast</summary>
 <select aria-label="Period" value={hours} onChange={e=>set(+e.target.value)}><option value="1">1 h</option><option value="24">24 h</option><option value="168">7 days</option></select>
 {lines.map(([label,k])=><div key={k}><Plot hours={hours} label={label!} points={s.series?.[k!]??[]}/>{s.days?.[k!]!=null && <small>About {Math.ceil(s.days[k!]!)} days left at the current rate</small>}</div>)}
 </details></>
}
export function Activity({s}:{s:Insights}){
 return <div className="soc-grid"><section className="card"><h2>Activity</h2>
 <div className="soc-scroll">{s.feed?.slice(0,40).map((v,i)=><div className="soc-agent" key={i}><small>{local(v.At)}</small>{v.Text}</div>)}{!s.feed?.length&&"No events yet"}</div></section>
 <section className="card"><h2>Notifications</h2>
 {["ntfy","discord","telegram"].map(k=><div key={k} className="soc-agent"><b>soc-{k}</b>{s.channels?.includes("soc-"+k)?"Configured":"Not configured"}</div>)}
 <p>Use the exact names above when adding destinations under <a href="#/alerts">Alerts</a>. Get notified when agents disconnect, the API fails, Suricata stops, disk usage reaches 80% or 90%, or a service recovers.</p>
 <small>Queue · {s.waiting??0} messages</small></section></div>
}
