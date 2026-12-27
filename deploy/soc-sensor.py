#!/usr/bin/python3
"""Run the installer on PVE. Lab.6 includes selected event fields and local resource metrics."""
import base64, getpass, json, os, re, ssl, subprocess, sys, tempfile, time
from pathlib import Path
import urllib.request, urllib.parse
from collections import Counter

CONF=Path('/etc/rackward-metrics')
APP=Path('/usr/local/sbin/rackward-metrics')
def run(*a, data=None):
    return subprocess.run(a,input=data,stdout=subprocess.PIPE,check=True).stdout

def save(path,data,mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(data)
        os.fchmod(f.fileno(),mode)
    os.replace(f.name,path)

def parse_stats(text):
    blocks=re.split(r'(?m)^Date:.*$',text)
    block=blocks[-1]
    result={}
    for key,label in [('kernel_drops','Drops'),('kernel_packets','Packets')]:
        match=re.search(r'(?m)^capture\.'+key+r'\s*\|\s*Total\s*\|\s*(\d+)',block)
        if match:
            result[label]=int(match[1])
    return result

def recent_alerts(path):
    events=[]
    with path.open('rb') as f:
        f.seek(max(0,path.stat().st_size-2097152))
        for line in reversed(f.read(2097152).splitlines()):
            try:
                row=json.loads(line)
                if row.get('event_type')!='alert':
                    continue
                a=row['alert']
                events.append(dict(Time=str(row['timestamp'])[:40],Src=str(row['src_ip'])[:48],Dst=str(row['dest_ip'])[:48],Category=str(a.get('category',''))[:72],Signature=str(a['signature'])[:140],Severity=int(a['severity'])))
                if len(events)==20:
                    break
            except (ValueError,TypeError,KeyError,AttributeError):
                continue
    return events

def log_sizes(root):
    try:
        sizes={p.name:p.stat().st_size for p in root.iterdir() if p.is_file() and not p.is_symlink() and p.suffix in ('.log','.json')}
        return dict(sorted(sizes.items(), key=lambda item:-item[1])[:10])
    except OSError:
        return {}

def host_sample():
    out={'Volumes':[],'Snapshots':[]}
    try:
        data=json.loads(run('lvs','--reportformat','json','-o','vg_name,lv_name,lv_attr,data_percent,metadata_percent'))
        for row in data['report'][0]['lv']:
            if row['lv_attr'].startswith('t'):
                out['Volumes'].append(dict(Name=row['vg_name']+'/'+row['lv_name'],Data=float(row['data_percent']),Metadata=float(row['metadata_percent'])))
    except Exception:
        out['Error']='Thin pool sample unavailable'
    try:
        node=run('hostname','-s').decode().strip()
        for kind in ['qemu','lxc']:
            prefix='/nodes/'+node+'/'+kind
            for vm in json.loads(run('pvesh','get',prefix,'--output-format','json')):
                ident=str(int(vm['vmid']))
                for snap in json.loads(run('pvesh','get',prefix+'/'+ident+'/snapshot','--output-format','json')):
                    if snap.get('snaptime') and snap['name']!='current':
                        out['Snapshots'].append(dict(Guest=kind+'/'+ident,Name=snap['name'],Created=int(snap['snaptime'])))
        if len(out['Snapshots'])>150:
            out['Snapshots']=sorted(out['Snapshots'],key=lambda x:x['Created'])[:150]
            out['Error']='Only the oldest 150 snapshots are shown'
    except Exception:
        out['Error']='Incomplete snapshot inventory'
    return out

def install_host(ct,url):
    if not ct.isdigit() or not re.fullmatch(r'https?://[a-zA-Z0-9.-]+(:[0-9]+)?',url):
        raise SystemExit('Invalid target')
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if b'lab.6' not in run('pct','exec',ct,'--','/usr/local/bin/rackward','version'):
        raise SystemExit('Upgrade to lab.6 first')
    if APP.exists() and (not (CONF/'target').exists() or (CONF/'target').read_text().splitlines()[0]!='pve'):
        raise SystemExit('Another sensor already exists here')
    key=os.urandom(32)
    guest_install(dict(kind='pve',url=url,key=base64.b64encode(key),code=base64.b64encode(Path(__file__).read_bytes())))
    with tempfile.NamedTemporaryFile(dir='/root') as f:
        f.write(key)
        f.flush()
        run('pct','push',ct,f.name,'/etc/rackward/soc-pve.key','--perms','0640')
    run('pct','exec',ct,'--','chown','root:rackward','/etc/rackward/soc-pve.key')
    print('Host sensor installed')

def extra_index(read,out,errors):
    try:
        result=read('/wazuh-findings-v5-*/_search',{'size':0,'aggs':{'last':{'max':{'field':'@timestamp'}}}})
        latest=result['aggregations']['last']['value']
        if latest:
            out['LastEvent']=int(latest/1000)
    except Exception:
        errors.append('Finding timestamp unavailable')
    try:
        aggs={'hosts':{'terms':{'field':'agent.name','size':128},'aggs':{'levels':{'terms':{'field':'vulnerability.severity','size':12}}}}}
        result=read('/wazuh-states-vulnerabilities-*/_search',{'size':0,'aggs':aggs})
        if result['_shards']['failed'] or not result['_shards']['total']:
            raise ValueError()
        hosts=result['aggregations']['hosts']
        if hosts['sum_other_doc_count']:
            errors.append('Vulnerability list truncated')
        out['Vulns']={b['key']:{k['key'].lower():k['doc_count'] for k in b['levels']['buckets']} for b in hosts['buckets']}
    except Exception:
        errors.append('Vulnerability index unavailable')
    out['Logs']=log_sizes(Path('/var/log/wazuh-indexer'))
    out['Logs'].update(log_sizes(Path('/var/wazuh-manager/logs')))

def ids():
    root=Path('/var/log/suricata')
    out={'Running':subprocess.run(['systemctl','is-active','--quiet','suricata.service']).returncode==0}
    try:
        out['LogBytes']=int(run('du','-sb',str(root)).split()[0])
        stats=root/'stats.log'
        if time.time()-stats.stat().st_mtime<180:
            with stats.open('rb') as f:
                f.seek(max(0,stats.stat().st_size-524288))
                out.update(parse_stats(f.read().decode(errors='replace')))
    except (OSError,subprocess.CalledProcessError):
        pass
    out['Logs']=log_sizes(root)
    try:
        out['Incidents']=recent_alerts(root/'eve.json')
    except OSError:
        out['Error']='EVE alerts unavailable'
    if 'Drops' not in out:
        out['Error']='No recent kernel_drops sample in stats.log'
    return out

def alerts(read,now):
    levels=Counter()
    seen=set()
    for offset in range(0,10000,100):
        page=read('/_plugins/_alerting/monitors/alerts?sortString=start_time&sortOrder=desc&size=100&startIndex='+str(offset))
        for a in page['alerts']:
            if int(a['start_time'])<(now-86400)*1000:
                return levels
            if a['id'] not in seen:
                levels['P'+str(int(a['severity']))]+=1
                seen.add(a['id'])
        if offset+len(page['alerts'])>=page['totalAlerts']:
            return levels
        if not page['alerts']:
            break
    raise ValueError('incomplete alerts')

def index():
    import http.client
    if not (CONF/'index.json').exists():
        return {'Error':'Run sudo rackward-metrics setup on Wazuh'}
    cfg=json.loads((CONF/'index.json').read_text())
    context=ssl.create_default_context(cafile=cfg['ca'])
    auth='Basic '+base64.b64encode((cfg['user']+':'+cfg['password']).encode()).decode()
    def read(path,body=None):
        c=http.client.HTTPSConnection(cfg['host'],9200,context=context,timeout=8)
        try:
            c.request('GET' if body is None else 'POST',path,None if body is None else json.dumps(body),
                      {'Authorization':auth,'Content-Type':'application/json'})
            response=c.getresponse()
            if response.status!=200:
                raise ValueError('HTTP '+str(response.status))
            return json.loads(response.read(4000000))
        finally:
            c.close()
    out={}
    errors=[]
    try:
        page=read('/wazuh-findings-v5-*/_count',{'query':{'range':{'@timestamp':{'gte':'now-24h','lte':'now'}}}})
        if page['_shards']['failed'] or not page['_shards']['total']:
            raise ValueError('index unavailable')
        out['Findings']=page['count']
    except Exception as e:
        errors.append('Findings: '+type(e).__name__)
    try:
        levels=alerts(read,int(time.time()))
        out.update(Alerts=sum(levels.values()),Levels=dict(levels))
    except Exception as e:
        errors.append('Alerts: '+type(e).__name__)
    extra_index(read,out,errors)
    if errors:
        out['Error']=' · '.join(errors)
    return out

def collect():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    kind,url=(CONF/'target').read_text().splitlines()
    try:
        data=ids() if kind=='ids' else host_sample() if kind=='pve' else index()
    except Exception as e:
        data={'Error':type(e).__name__}
    data['At']=int(time.time())
    nonce=os.urandom(12)
    packet=nonce+AESGCM((CONF/'key').read_bytes()).encrypt(nonce,json.dumps(data).encode(),kind.encode())
    req=urllib.request.Request(url+'/lab-sample/'+kind,data=packet,headers={'Content-Type':'application/octet-stream'})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=10) as r:
        if r.status!=204:
            raise RuntimeError('sensor rejected')
    print(kind,data.get('Error','sample delivered'))

def setup():
    host=input('Local indexer TLS host or IP (without port): ').strip()
    if not re.fullmatch('[a-zA-Z0-9.-]+',host):
        raise SystemExit('Invalid hostname')
    ca=input('Local CA PEM file [/etc/wazuh-indexer/certs/root-ca.pem]: ').strip() or '/etc/wazuh-indexer/certs/root-ca.pem'
    ssl.create_default_context(cafile=ca)
    user=input('Read-only indexer account: ').strip()
    if not user or user.lower() in ('admin','root'):
        raise SystemExit('Use a restricted reader')
    password=getpass.getpass('Indexer password: ')
    if not password:
        raise SystemExit('Empty password')
    save(CONF/'index.json',json.dumps(dict(host=host,ca=ca,user=user,password=password)).encode())
    run('systemctl','start','rackward-metrics.service')
    print('Check the SOC tab in one minute.')

def guest_install(bundle):
    CONF.mkdir(mode=0o700,exist_ok=True)
    save(APP,base64.b64decode(bundle['code']),0o755)
    save(CONF/'key',base64.b64decode(bundle['key']))
    save(CONF/'target',(bundle['kind']+'\n'+bundle['url']).encode())
    base=Path('/etc/systemd/system')
    save(base/'rackward-metrics.service',b"""[Unit]
Description=Publish encrypted local SOC totals
After=network-online.target
[Service]
Type=oneshot
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
TimeoutStartSec=50
ExecStart=/usr/bin/python3 -I /usr/local/sbin/rackward-metrics collect
""",0o644)
    save(base/'rackward-metrics.timer',b"""[Unit]
Description=Sample SOC counters
[Timer]
OnBootSec=15
OnUnitActiveSec=60
AccuracySec=5
[Install]
WantedBy=timers.target
""",0o644)
    run('systemctl','daemon-reload')
    run('systemctl','enable','--now','rackward-metrics.timer')

def pve(ct,url,ids_vm,index_vm):
    if not re.fullmatch(r'https?://[a-zA-Z0-9.-]+(:[0-9]+)?',url):
        raise SystemExit('Invalid Rackward address')
    if not all(i.isdigit() for i in [ct,ids_vm,index_vm]) or len(set([ct,ids_vm,index_vm]))!=3:
        raise SystemExit('Use three different numeric IDs')
    version=run('pct','exec',ct,'--','/usr/local/bin/rackward','version')
    if b'lab.6' not in version:
        raise SystemExit('Upgrade to lab.6 first')
    def guest(vm,cmd,data=None):
        args=['qm','guest','exec',vm,'--timeout','60']
        if data is not None:
            args+=['--pass-stdin','1']
        r=json.loads(run(*args,'--','/usr/bin/python3','-I',*(['-'] if data is not None else ['-c',cmd]),data=data))
        if r.get('exitcode')!=0:
            raise SystemExit('VM '+vm+' failed. Verify the guest agent and python3-cryptography. '+r.get('err-data','')[-300:])
    src=Path(__file__).read_bytes()
    for vm,kind in [(ids_vm,'ids'),(index_vm,'index')]:
        guest(vm,'from cryptography.hazmat.primitives.ciphers.aead import AESGCM;from pathlib import Path;assert Path("/var/log/suricata").is_dir()' if kind=='ids' else 'from cryptography.hazmat.primitives.ciphers.aead import AESGCM;from pathlib import Path;assert Path("/etc/wazuh-indexer").is_dir()')
        key=os.urandom(32)
        bundle={'kind':kind,'url':url,'key':base64.b64encode(key).decode(),'code':base64.b64encode(src).decode()}
        installer=src.split(b"\nif __name__==",1)[0]+b"\nguest_install("+repr(bundle).encode()+b")\n"
        guest(vm,None,installer)
        with tempfile.NamedTemporaryFile(dir='/root') as f:
            f.write(key)
            f.flush()
            run('pct','push',ct,f.name,'/etc/rackward/soc-'+kind+'.key','--perms','0640')
        run('pct','exec',ct,'--','chown','root:rackward','/etc/rackward/soc-'+kind+'.key')
        print('Configured',kind,'on VM',vm)
    print('On first install only, run sudo /usr/local/sbin/rackward-metrics setup on the indexer VM.')

if __name__=='__main__':
    if sys.argv[1]=='host':
        install_host(*sys.argv[2:])
    elif sys.argv[1]=='pve':
        pve(*sys.argv[2:])
    elif sys.argv[1]=='setup':
        setup()
    elif sys.argv[1]=='collect':
        collect()
