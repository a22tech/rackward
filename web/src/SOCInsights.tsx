import { useState } from "react";
import type { HealthDTO } from "./api";

type Point={At:number;Value:number};
type Sensor={At:number;Running?:boolean;Drops?:number;Packets?:number;LogBytes?:number;Alerts?:number;Findings?:number;Levels?:Record<string,number>;Error?:string};
export type Insights={series?:Record<string,Point[]>;days?:Record<string,number>;feed?:{At:number;Text:string}[];ids?:Sensor;index?:Sensor;channels?:string[];waiting?:number;last?:number};
export const local=(ts:number|string)=>new Date(typeof ts==="number"?ts*1000:ts).toLocaleString("sv-SE",{timeZone:"Europe/Stockholm"});
const num=(n?:number)=>n==null?"—":n.toLocaleString("sv-SE");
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
 <section className="card"><small>SOC HEALTH · drift</small>
 <div className="soc-num" style={{color:score===100?"#38bfaf":"#efbd59"}}>{score} / 100</div>
 <details><summary>{tests.filter(Boolean).length} av {tests.length} kontroller OK</summary>
 Andel aktuella gäster i drift, anslutna agenter, fungerande Wazuh-API, uppmätta filsystem under 80 % och Suricata när tjänstestatus finns. Saknade diskar och sensorer ingår inte. Detta mäter drift, inte säkerhetsnivå.</details>
 {!recent(s.last)&&<p role="alert">Bakgrundskontroll saknas eller är för gammal.</p>}
 </section>
 <section className="card"><small>SURICATA · {ids?local(ids.At):"ingen aktuell mätning"}</small>
 <div className="soc-num">{ids?.Running==null?"—":ids.Running?"Aktiv":"Stoppad"}</div>
 <div>Kernel drops <b>{num(ids?.Drops)}</b> · paket <b>{num(ids?.Packets)}</b></div>
 <small>Räknare sedan start · loggar {ids?.LogBytes==null?"—":(ids.LogBytes/1073741824).toFixed(2)+" GiB"}{delta!=null?" · "+(delta>=0?"+":"")+delta.toFixed(2)+" GiB/dygn":""}</small>
 {ids?.Error&&<p>{ids.Error}</p>}</section>
 <section className="card"><small>WAZUH · senaste 24 h</small>
 <div className="soc-num">{num(ix?.Alerts)} larm</div>
 <div>{num(ix?.Findings)} regelfynd</div>
 {Object.entries(ix?.Levels??{}).map(([k,v])=><span className="soc-tag" key={k}>{k} {num(v)}</span>)}
 <small>{ix?.Error|| (ix?local(ix.At):"Ingen aktuell indexerarmätning")}</small></section>
 </div>
 {fs.filter(d=>d.used_pct!>=80).map(d=><div role="alert" key={diskKey(d)} className="soc-warning">{d.used_pct!>=90?"Kritisk":"Varning"} · {d.device_name} {d.name} · {d.used_pct!.toFixed(1)} %</div>)}
 </>
}
function Plot({points,label,hours}:{points:Point[];label:string;hours:number}){
 const end=Date.now()/1000,span=hours*3600;
 const p=points.filter(v=>v.At>end-span);
 if(p.length<2)return <small>{label} · samlar mätvärden</small>;
 const line=p.map((v,i)=>(i===0||v.At-p[i-1]!.At>2100?"M":"L")+((v.At-end+span)/span*300).toFixed(2)+","+(48-Math.min(100,v.Value)*.46).toFixed(2)).join(" ");
 return <div><small>{label} · max {Math.max(...p.map(v=>v.Value)).toFixed(1)} %</small>
 <svg viewBox="0 0 300 50" width="100%" role="img" aria-label={label+" i procent"}>
 <path d="M0 2H300 M0 25H300 M0 48H300" stroke="#8595ac38"/>
 <path d={line} stroke="#52c6bc" strokeWidth="1.8" fill="none"/></svg>
 <small>{local(p[0]!.At)} → {local(p[p.length-1]!.At)}</small></div>
}
export function History({s,id,fs}:{s:Insights;id:string;fs:HealthDTO[]}){
 const [hours,set]=useState(24);
 const root=fs.find(d=>d.name==="/");
 const days=root?s.days?.[diskKey(root)]:undefined;
 const lines=[["CPU","cpu/"+id],["RAM","ram/"+id],...fs.map(d=>[d.name,diskKey(d)])];
 return <><p><small>{days==null?"Prognos / · kräver minst 24 h växande trend":"Prognos / · fullt om ca "+(days<1?"<1":Math.round(days))+" dygn"}</small></p>
 <details><summary>Historik & prognos</summary>
 <select aria-label="Period" value={hours} onChange={e=>set(+e.target.value)}><option value="1">1 h</option><option value="24">24 h</option><option value="168">7 dygn</option></select>
 {lines.map(([label,k])=><div key={k}><Plot hours={hours} label={label!} points={s.series?.[k!]??[]}/>{s.days?.[k!]!=null && <small>Ca {Math.ceil(s.days[k!]!)} dygn kvar vid nuvarande trend</small>}</div>)}
 </details></>
}
export function Activity({s}:{s:Insights}){
 return <div className="soc-grid"><section className="card"><h2>Aktivitet</h2>
 <div className="soc-scroll">{s.feed?.slice(0,40).map((v,i)=><div className="soc-agent" key={i}><small>{local(v.At)}</small>{v.Text}</div>)}{!s.feed?.length&&"Inga händelser ännu"}</div></section>
 <section className="card"><h2>Notifieringar</h2>
 {["ntfy","discord","telegram"].map(k=><div key={k} className="soc-agent"><b>soc-{k}</b>{s.channels?.includes("soc-"+k)?"Konfigurerad":"Ej konfigurerad"}</div>)}
 <p>Skapa mottagare med exakt namnen ovan under <a href="#/alerts">Alerts</a>. SOC skickar vid agentavbrott, API-fel, stoppad Suricata, disk 80 % och 90 % samt återställning.</p>
 <small>Kö · {s.waiting??0} meddelanden</small></section></div>
}
