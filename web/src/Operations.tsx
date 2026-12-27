import { useEffect, useState, type ReactNode } from "react";
import { api, type Topology, type DeviceDTO, type IPAMReport, type BackupsReport, type ConfigsReport, type HealthDTO, type Impact } from "./api";
import { local } from "./SOCInsights";
import type { Snapshot } from "./SOCPage";

type Port={Name:string;Label:string;Speed:number;In:number|null;Out:number|null;Watts:number|null;Up:boolean};
type Station={MAC:string;AP:string;SSID:string;IP:string;Band:string;RSSI:number;Since:number;VLAN:number;In:number|null;Out:number|null};
type Net={Name:string;Host:string;At:number;Ports?:Port[];Clients?:Station[];Capacity?:number;Used?:number;Zones?:string[];Rules?:{From:string;To:string;Scope:string;Limited:boolean}[];Warning?:string};
type Incident={Time:string;Src:string;Dst:string;Severity:number;Category:string;Signature:string};
type ExtraSensor={At:number;Incidents?:Incident[];Vulns?:Record<string,Record<string,number>>;Logs?:Record<string,number>;LastEvent?:number;Error?:string;Volumes?:{Name:string;Data:number;Metadata:number}[];Snapshots?:{Guest:string;Name:string;Created:number}[]};
export type Extra={lastTraffic?:number;network?:Net[];policy?:Record<string,string>;drift?:{At:number;Text:string}[];probe?:string;ignore?:string[];snapshotDays:number;idleMinutes:number;ids?:ExtraSensor;index?:ExtraSensor;pve?:ExtraSensor};
const now=()=>Date.now()/1000;
const fresh=(v?:{At:number},max=180)=>!!v&&now()-v.At<max;
const fmt=(n?:number|null,u="")=>n==null?"—":n.toLocaleString("en-GB",{maximumFractionDigits:2})+u;
const heat=(p:Port)=>p.In==null||p.Out==null||!p.Speed?"#8896ab":Math.max(p.In,p.Out)/p.Speed>=.8?"#fb7185":Math.max(p.In,p.Out)/p.Speed>=.5?"#f5ba56":"#38bfaf";
const norm=(s:string)=>s.toLowerCase().split(".")[0]!;
const pair=(n:Net,a:string,b:string)=>(n.Rules??[]).filter(r=>[a,"*"].includes(r.From)&&[b,"*"].includes(r.To));
function Row({a,b,warn=false}:{a:ReactNode;b:ReactNode;warn?:boolean}){return <div className="soc-agent"><span>{a}</span><strong className={warn?"op-warn":""}>{b}</strong></div>}
function Panel({title,children}:{title:string;children:ReactNode}){return <section className="card op-panel"><h3>{title}</h3>{children}</section>}
function Trend({s,k,unit}:{s:Snapshot;k:string;unit:string}){
 const points=s.series?.[k]?.slice(-360)??[],last=points.at(-1);
 if(!last)return <small>Waiting for samples</small>;
 const max=Math.max(.001,...points.map(p=>p.Value));
 return <div className="op-trend"><span>{fmt(last.Value,unit)} <small>· {local(last.At)}</small></span>
 {points.length>1&&<svg viewBox="0 0 180 32" width="180" height="32" role="img" aria-label={k+" recent samples"}><path d={points.map((p,i)=>(!i||p.At-points[i-1]!.At>1500?"M":"L")+(i*178/(points.length-1))+","+(31-p.Value/max*29)).join(" ")} fill="none" stroke="#38bfaf" strokeWidth="2"/></svg>}</div>
}
export function heatFor(t:Topology|undefined,nets:Net[]){
 const out=new Map<string,string>();
 for(const link of t?.links??[])for(const side of [link.a,link.b]){
 const node=t?.nodes.find(d=>d.id===side.device_id);
 const net=nets.find(n=>fresh(n,900)&&(n.Host===node?.mgmt_ip||node?.sources?.includes(n.Name)));
 const p=net?.Ports?.find(x=>x.Name===side.interface);
 if(p&&p.Speed&&p.In!=null)out.set(link.id,heat(p));
 }
 return out;
}
export function useHeat(active:boolean){
 const [nets,set]=useState<Net[]>([]);
 useEffect(()=>{if(!active)return;let live=true;const load=async()=>{try{const r=await fetch("/api/soc/network",{cache:"no-store"});const data=await r.json();if(live)set(r.ok&&Array.isArray(data)?data:[])}catch{if(live)set([])}};void load();const timer=setInterval(load,60000);return()=>{live=false;clearInterval(timer)}},[active]);
 return nets;
}
function Matrix({n,s}:{n:Net;s:Snapshot}){
 const zones=n.Zones??[];const [focus,set]=useState<string[]>([]);
 return <Panel title={n.Name+" · Zone policy"}>
 <small>Explicit forwarding and accept rules. Select a cell to inspect it. Defaults, rule order and custom chains can change effective access.</small>
 <div className="op-table"><table><thead><tr><th>From ↓ To →</th>{zones.map(b=><th key={b}>{b}</th>)}</tr></thead><tbody>
 {zones.map(a=><tr key={a}><th>{a}</th>{zones.map(b=>{
 const rules=pair(n,a,b),mode=rules.some(x=>!x.Limited)?"open":rules.length?"limited":"none",want=s.policy?.[a+">"+b];
 return <td key={b}>{a===b?"·":<button className={want&&mode!==want?"op-warn":"op-"+mode} onClick={()=>set([a,b])}>{mode}{want&&mode!==want?" !":""}</button>}</td>})}</tr>)}
 </tbody></table></div>
 {focus.length===2&&<><h4>{focus.join(" → ")} · expected {s.policy?.[focus.join(">")]??"unset"}</h4>{pair(n,focus[0]!,focus[1]!).map((r,i)=><p key={i}><code>{r.Scope}</code></p>)}</>}
 <small>None = no explicit allow found · limited = conditional · open = broad allow · ! = policy mismatch</small></Panel>
}
function IncidentList({rows}:{rows?:Incident[]}){
 return <div className="soc-scroll">{!rows?.length&&<small>{rows?"No alerts in the sampled EVE tail.":"No recent EVE sample."}</small>}{rows?.map((e,i)=><Row key={i} warn={e.Severity===1} a={<><b>{e.Signature}</b><br/><small>{e.Time} · {e.Category} · {e.Src} → {e.Dst}</small></>} b={"P"+e.Severity}/>)}</div>
}
function DeviceView({s,devices,t}:{s:Snapshot;devices:DeviceDTO[];t?:Topology}){
 const [id,select]=useState(new URLSearchParams(location.hash.split("?")[1]).get("device")??"");
 const d=devices.find(x=>x.id===id)??devices[0];
 const [impact,show]=useState<Impact>();
 useEffect(()=>{let ok=true;show(undefined);if(d)void api.impact("device:"+d.id).then(r=>{if(ok)show(r)}).catch(()=>{});return()=>{ok=false}},[d?.id]);
 if(!d)return <p>Waiting for inventory.</p>;
 const agent=agentFor(s,d),wifi=s.network?.filter(n=>fresh(n,900)).flatMap(n=>n.Clients??[]).find(c=>d.macs?.includes(c.MAC));
 const links=t?.links.filter(l=>[l.a.device_id,l.b.device_id].includes(d.id))??[];
 const vulns=fresh(s.index)?Object.entries(s.index?.Vulns??{}).find(([name])=>norm(name)===norm(agent?.name??d.name))?.[1]:undefined;
 return <><select aria-label="Device" value={d.id} onChange={e=>select(e.target.value)}>{devices.map(v=><option key={v.id} value={v.id}>{v.name} · {v.mgmt_ip}</option>)}</select>
 <div className="soc-grid"><Panel title={d.name}><a href={"#/device/"+d.id}>Inventory</a> · <a href={"#/map?device="+d.id}>Map</a>
 <Row a="Address" b={d.mgmt_ip??"Unknown"}/><Row a="MAC" b={d.macs?.join(", ")||"Unknown"}/>
 <Row a="Wazuh name match" b={agent?.status??"Unmatched"}/><Row a="Critical / high" b={vulns?(vulns.critical??0)+" / "+(vulns.high??0):"Unknown"}/>
 {wifi&&<><Row a={wifi.SSID} b={wifi.Band+" · VLAN "+wifi.VLAN}/><Trend s={s} k={"wifi/"+wifi.MAC} unit=" Mbps"/></>}
 {links.map(l=>{const end=l.a.device_id===d.id?l.b:l.a,node=t?.nodes.find(x=>x.id===end.device_id),src=s.network?.find(n=>n.Host===node?.mgmt_ip);
 return <div key={l.id}><Row a={node?.name} b={end.interface||l.evidence?.[0]||l.source}/>{src&&end.interface&&<><small>Shared port traffic · inbound / outbound</small>{["rx","tx"].map(k=><Trend key={k} s={s} k={k+"/"+src.Name+"/"+end.interface} unit=" Mbps"/>)}</>}</div>})}
 </Panel><Panel title="Dependency map"><small>Potential impact if {d.name} goes offline</small>
 {impact?<>{[...impact.devices,...impact.degraded].map((x,i)=><Row key={i} a={x.via||d.name} b={"→ "+x.name+" · "+x.reason.replaceAll("_"," ")}/>)}{impact.services.map(x=><Row key={x.id} a={x.device_name??"Service"} b={"→ "+x.name}/>)}{impact.apps.map(a=><p key={a}>→ {a}</p>)}{!impact.devices.length&&!impact.degraded.length&&!impact.services.length&&!impact.apps.length&&<p>No dependencies reported.</p>}</>:<p>Impact data unavailable</p>}</Panel></div>
 <Panel title="Suricata · matching IP"><IncidentList rows={fresh(s.ids)?s.ids?.Incidents?.filter(x=>x.Src===d.mgmt_ip||x.Dst===d.mgmt_ip):undefined}/></Panel></>
}
function agentFor(s:Snapshot,d:DeviceDTO){
 const w=s.wazuh;if(!w||w.error||now()-w.at>180)return;
 const matches=w.agents?.filter(a=>[norm(d.name),norm(d.hostname??"")].includes(norm(a.name)));
 return matches?.length===1?matches[0]:undefined
}
export function Operations({s,tab,health}:{s:Snapshot;tab:string;health:HealthDTO[]}){
 const [dev,setDev]=useState<DeviceDTO[]>([]),[topo,setTopo]=useState<Topology>(),[ip,setIP]=useState<IPAMReport>(),[backup,setBackup]=useState<BackupsReport>(),[configs,setConfigs]=useState<ConfigsReport>();
 useEffect(()=>{let live=true;
 function read<T>(p:Promise<T>,set:(d:T)=>void){void p.then(v=>{if(live)set(v)}).catch(()=>{})}
 const load=()=>{read(api.deviceList(),setDev);read(api.topology(),setTopo);read(api.ipam(),setIP);read(api.backups(),setBackup);read(api.configs(),setConfigs)};
 load();const timer=setInterval(load,60000);return()=>{live=false;clearInterval(timer)}},[]);
 const nets=s.network??[],colors=heatFor(topo,nets),ids=fresh(s.ids)?s.ids:undefined,index=fresh(s.index)?s.index:undefined,pve=fresh(s.pve)?s.pve:undefined;
 const alerts=s.feed?.slice(0,6),hosts=dev.filter(d=>d.present&&["client","server"].includes(d.kind)&&!s.ignore?.includes(d.name)),missing=hosts.filter(d=>!agentFor(s,d));
 const wan=nets.filter(n=>fresh(n,900)).flatMap(n=>n.Ports??[]).find(p=>p.Name==="wan");
 if(tab==="Devices")return <DeviceView s={s} devices={dev} t={topo}/>;
 if(tab==="Network")return <>
 <Panel title="Internet quality">{s.probe?<><small>ICMP · {s.probe} · four probes per check</small><div className="soc-grid">{["latency","jitter","loss"].map(k=><div key={k}><h4>{k}</h4><Trend s={s} k={k} unit={k==="loss"?"%":" ms"}/></div>)}</div>{s.feed?.filter(x=>x.Text.startsWith("Internet")).slice(0,5).map((v,i)=><Row key={i} a={local(v.At)} b={v.Text}/>)}</>:<p>Optional probe off. Set Probe in lab.json to a trusted IP.</p>}</Panel>
 {nets.map(n=><Panel key={n.Name} title={n.Name+" · "+n.Host}>
 <small>{local(n.At)} · {fresh(n,900)?"Average over the last two scans":"Stale sample"} · {n.Warning}</small>
 {n.Capacity!=null&&<Row a={"PoE budget · "+fmt(n.Capacity," W")} b={n.Used==null?"Usage unavailable":fmt(n.Capacity-n.Used," W free")}/>}
 {n.Name.toLowerCase().startsWith("wlc-")&&!n.Clients?.length&&<p>No wireless station rows. Check support and read access.</p>}
 {n.Clients?.map(c=><details key={c.MAC}><summary>{c.SSID} · {c.IP||c.MAC} · {c.Band||"Unknown band"} · {c.RSSI?c.RSSI+" dBm":"RSSI unavailable"}</summary>
 <p>{c.MAC} · AP {c.AP} · VLAN {c.VLAN||"unknown"} · observed since {local(c.Since)}</p><Trend s={s} k={"wifi/"+c.MAC} unit=" Mbps"/></details>)}
 <div className="op-table"><table><thead><tr><th>Interface</th><th>Label</th><th>In Mbps</th><th>Out Mbps</th><th>PoE W</th><th>Load</th></tr></thead><tbody>
 {n.Ports?.filter(p=>p.Up||!!p.Watts).map(p=><tr key={p.Name}><td>{p.Name}</td><td>{p.Label}</td><td>{fmt(p.In)}</td><td>{fmt(p.Out)}</td><td>{fmt(p.Watts)}</td><td><span style={{color:heat(p)}}>● </span>{p.Speed&&p.In!=null&&p.Out!=null?fmt(100*Math.max(p.In,p.Out)/p.Speed,"%"):"—"}</td></tr>)}</tbody></table></div>
 <details><summary>Traffic history</summary>{n.Ports?.filter(p=>p.Up).map(p=><div key={p.Name}><b>{p.Name}</b>{["rx","tx"].map(k=><div key={k}>{k==="rx"?"Inbound":"Outbound"}<Trend s={s} k={k+"/"+n.Name+"/"+p.Name} unit=" Mbps"/></div>)}</div>)}</details></Panel>)}
 <Panel title="DHCP and address conflicts"><a href="#/ipam">Open IPAM</a>{ip?.conflicts?.map(c=><Row key={c.ip} a={c.ip} b={c.devices.map(d=>d.name).join(" / ")} warn/>)}
 {ip?.subnets?.map(x=>{const total=x.pools?.reduce((a,p)=>a+p.count,0)??0,free=x.free?.filter(p=>p.in_pool).reduce((a,p)=>a+p.count,0)??0;
 return <Row key={x.cidr} a={x.cidr+" · "+(x.name??"")} b={total?free+" / "+total+" pool addresses free":x.used+" known addresses"} warn={total>0&&free/total<=.1}/>})}</Panel></>;
 if(tab==="Security")return <>
 <div className="soc-grid"><Panel title="Sensor coverage">{[["Suricata",ids],["Wazuh indexer",index],["Proxmox host",pve]].map(([name,v])=>{const sensor=v as ExtraSensor|undefined;return <Row key={String(name)} a={String(name)} b={sensor?.Error||(sensor?local(sensor.At):"No fresh sample")} warn={!sensor||!!sensor.Error}/>})}
 <Row a="Last indexed finding" b={index?.LastEvent?local(index.LastEvent):"Unknown"} warn={!!index?.LastEvent&&now()-index.LastEvent>60*s.idleMinutes}/>
 <Row a="Last observed packet activity" b={ids&&s.lastTraffic?local(s.lastTraffic):"Unknown"} warn={!!s.lastTraffic&&now()-s.lastTraffic>60*s.idleMinutes}/>
 <small>Packets per second</small><Trend s={s} k="pps" unit=" pps"/><small>Kernel drop ratio</small><Trend s={s} k="drop-rate" unit="%"/></Panel>
 <Panel title="Wazuh · vulnerability records"><small>Critical / high by agent</small>{index?.Vulns?Object.entries(index.Vulns).map(([name,v])=><Row key={name} a={name} b={(v.critical??0)+" / "+(v.high??0)} warn={!!v.critical}/>):<p>Requires index access and a lab.6 sensor.</p>}{index?.Vulns&&Object.keys(index.Vulns).length===0&&<p>No agent buckets reported.</p>}</Panel></div>
 <Panel title="Latest Suricata alerts"><IncidentList rows={ids?.Incidents}/></Panel>
 <Panel title="Agent coverage"><small>Present clients and servers without a unique agent name match. Review exceptions before treating these as gaps.</small>
 <p>{missing.length} / {hosts.length} unmatched</p><div className="soc-scroll">{missing.map(d=><Row key={d.id} a={<a href={"#/device/"+d.id}>{d.name}</a>} b={d.mgmt_ip}/>)}</div></Panel>
 {nets.filter(n=>n.Zones?.length).map(n=><Matrix key={n.Name} n={n} s={s}/>)}
 <Panel title="Configuration changes"><a href="#/configs">Open configuration history</a><div className="soc-scroll">{s.drift?.map((e,i)=><Row key={i} a={local(e.At)} b={e.Text}/>)}{!s.drift?.length&&<p>No observed changes since baseline.</p>}</div>
 {configs?.configs?.map(c=><Row key={c.key} a={<a href={"#/configs?key="+encodeURIComponent(c.key)}>{c.name}</a>} b={c.versions+" versions"}/>)}</Panel></>;
 if(tab==="Infrastructure")return <>
 <Panel title="Thin pools">{!pve&&<p>Waiting for the optional Proxmox host sensor.</p>}{pve?.Error}
 {pve?.Volumes?.map(v=><div key={v.Name}>{["data","metadata"].map(kind=>{const k="disk/thin/"+v.Name+"/"+kind,value=kind==="data"?v.Data:v.Metadata;return <Row key={kind} a={v.Name+" · "+kind} b={fmt(value,"%")+(s.days?.[k]!=null?" · "+Math.ceil(s.days[k]!)+" days left":"")} warn={value>=80}/>})}</div>)}
 <h4>Snapshots · review after {s.snapshotDays} days</h4>{pve?.Snapshots?.map(x=><Row key={x.Guest+x.Name} a={x.Guest+" · "+x.Name} b={local(x.Created)} warn={now()-x.Created>s.snapshotDays*86400}/>)}{pve&&!pve.Error&&!pve.Snapshots?.length&&<small>No snapshots reported.</small>}</Panel>
 <div className="soc-grid"><Panel title="Backup coverage"><a href="#/backups">Jobs and verification</a>{backup?.items?.map(x=><Row key={x.key} a={x.name||x.target} b={x.status+" · "+(x.last_success?local(x.last_success):"No success reported")} warn={x.flagged}/>)}{!backup?.items?.length&&<p>No guest backup records available.</p>}{backup?.stores?.map(x=><Row key={x.name} a={x.name} b={x.verify_failed==null?"Verification unknown":x.verify_failed+" verification failures"} warn={!!x.verify_failed}/>)}</Panel>
 <Panel title="TLS certificates"><a href="#/health">Health</a>{health.filter(h=>h.kind==="cert").map(h=><Row key={h.device_id+h.name} a={h.name} b={h.not_after?local(h.not_after):h.summary} warn={!!h.not_after&&Date.parse(h.not_after)<Date.now()+30*86400000}/>)}{!health.some(h=>h.kind==="cert")&&<p>No certificate samples.</p>}</Panel></div>
 <Panel title="Log growth">{Object.entries(s.series??{}).filter(([k])=>k.startsWith("log/")).map(([k,p])=>{const end=p.at(-1),start=p.find(v=>v.At>now()-86400);return <Row key={k} a={k.slice(4)} b={end&&start&&end!==start?fmt((end.Value-start.Value)/1048576," MiB since "+local(start.At)):"Collecting data"}/>})}<small>Net change over up to 24 hours, including rotation.</small></Panel></>;
 return <><div className="soc-grid"><Panel title="WAN · in / out"><b className="op-big">{fmt(wan?.In)} / {fmt(wan?.Out)}</b> Mbps</Panel><Panel title="IP conflicts"><b className="op-big">{ip?.conflicts?.length??"—"}</b></Panel><Panel title="Wazuh coverage"><b className="op-big">{hosts.length?hosts.length-missing.length+" / "+hosts.length:"—"}</b> matched by name</Panel></div>
 <div className="soc-grid"><Panel title="Network links"><a href="#/map">Open map</a> · <small>Port load · teal &lt;50% · amber ≥50% · red ≥80%</small>
 <div className="soc-scroll">{topo?.links.slice(0,24).map(l=>{const label=(id:string)=>topo.nodes.find(d=>d.id===id)?.name??id;return <div key={l.id} className="op-link"><span>{label(l.a.device_id)}</span><i style={{background:l.status==="down"?"#fb7185":colors.get(l.id)??"#738099"}}/><span>{label(l.b.device_id)}</span></div>})}</div></Panel>
 <Panel title="Recent activity">{alerts?.map((a,i)=><Row key={i} a={local(a.At)} b={a.Text}/>)}</Panel></div>
 {tab==="Wallboard"&&<Panel title="Suricata alerts"><IncidentList rows={ids?.Incidents?.slice(0,4)}/></Panel>}</>
}
