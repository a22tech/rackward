#!/usr/bin/python3
"""Lab helper. The HTTP server can request an update but cannot select its contents."""
import base64, getpass, hashlib, io, json, os, re, shutil, ssl, subprocess
import sys, tarfile, tempfile, time, urllib.error, urllib.parse, urllib.request, zipfile
from pathlib import Path

CONF = Path('/etc/rackward-lab')
RUN = Path('/run/rackward-lab')
STATE = Path('/var/lib/rackward-updater')
BIN = Path('/usr/local/bin/rackward')
SIGNAL = Path('/var/lib/rackward/.lab-request')
REPO = 'a22tech/rackward'
BRANCH = 'feature/snmp-vlan-openwrt'
API = 'https://api.github.com/repos/' + REPO + '/actions/'

def check(ok, text='Invalid response'):
    if not ok:
        raise ValueError(text)

def save(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
        os.fchmod(f.fileno(), mode)
    os.replace(f.name, path)

def report(path, **values):
    save(path, json.dumps(dict(at=int(time.time()), **values)).encode(), 0o640)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None

def request(url, auth=None, method='GET', ca=None, limit=4000000, artifact=False):
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca)))
    req = urllib.request.Request(url,method=method)
    if auth:
        req.add_unredirected_header('Authorization',auth)
    try:
        response = op.open(req,timeout=25)
    except urllib.error.HTTPError as ex:
        if not artifact or ex.code!=302:
            raise
        # The signed storage URL must never receive the GitHub token.
        target = ex.headers['Location']
        check(urllib.parse.urlsplit(target).scheme=='https')
        response = op.open(target,timeout=45)
    with response:
        buf=response.read(limit+1)
        check(len(buf)<=limit,'Response too large')
        return buf

def wazuh(config):
    url=config['url']
    basic=base64.b64encode((config['user']+':'+config['password']).encode()).decode()
    token=request(url+'/security/user/authenticate?raw=true','Basic '+basic,'POST',config['ca']).decode().strip()
    check(token)
    rows=[]
    for page in range(100):
        body=json.loads(request(url+'/agents?limit=100&offset='+str(len(rows))+'&sort=%2Bid&select=id,name,status,lastKeepAlive',
                                'Bearer '+token,ca=config['ca']))
        check(body.get('error')==0)
        data=body['data']
        check(not data.get('total_failed_items'))
        for a in data['affected_items']:
            rows.append({k:str(a.get(k) or '') for k in ('id','name','status','lastKeepAlive')})
        if len(rows)>=data['total_affected_items']:
            check(len(set(a['id'] for a in rows))==len(rows))
            return [a for a in rows if a['id']!='000']
        check(data['affected_items'])
    raise ValueError('Too many agents')

def poll():
    path=RUN/'sensor/wazuh.json'
    try:
        raw=(Path(os.environ['CREDENTIALS_DIRECTORY'])/'wazuh').read_text()
        if not raw:
            report(path,error='Manager not configured',agents=[])
            return
        cfg=json.loads(raw)
        agents=wazuh(cfg)
        # Keep the last successful sample across transient manager outages.
        last=path.with_name('last.json')
        old=json.loads(last.read_text()) if last.exists() else {}
        for a in agents:
            if old.get(a['id'])!=a['status'] and (a['id'] in old or a['status']=='disconnected'):
                print('Wazuh agent',json.dumps(a['id']),json.dumps(a['name']),json.dumps(a['status']))
        save(last,json.dumps({a['id']:a['status'] for a in agents}).encode())
        report(path,agents=agents)
    except Exception as e:
        report(path,error='Manager unavailable · check API, permissions and TLS ('+type(e).__name__+')',agents=[])
        raise SystemExit(1)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def unpack(buf,digest):
    check('sha256:'+sha(buf)==digest,'Artifact checksum')
    with zipfile.ZipFile(io.BytesIO(buf)) as z:
        info=z.getinfo('rackward-lab-linux-amd64.tar.gz')
        check(info.file_size<80000000)
        data=z.read(info)
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as t:
        def read(name,limit):
            member=t.getmember(name)
            check(member.isfile() and member.size<=limit)
            return t.extractfile(member).read()
        binary=read('rackward',140000000)
        check(binary[:6]==b'\x7fELF\x02\x01' and binary[18:20]==b'\x3e\x00')
        check([sha(binary),'rackward'] in [s.split() for s in read('SHA256SUMS',4096).decode().splitlines()])
        return binary

def latest():
    auth='Bearer '+(CONF/'github').read_text().strip()
    def gh(path):
        return json.loads(request(API+path,auth))
    runs=gh('workflows/lab.yml/runs?event=push&status=success&per_page=1&branch='+urllib.parse.quote(BRANCH,safe=''))['workflow_runs']
    check(runs,'No successful build')
    r=runs[0]
    check(r['head_repository']['full_name'].lower()==REPO and r['head_branch']==BRANCH and r['event']=='push'
          and r['conclusion']=='success' and r['path']=='.github/workflows/lab.yml')
    num=int(r['id'])
    if num<=int((STATE/'run').read_text()):
        return None
    arts=gh('runs/'+str(num)+'/artifacts')['artifacts']
    a,=[a for a in arts if not a['expired'] and a['name']=='rackward-lab-linux-amd64']
    check(a['workflow_run']['head_sha']==r['head_sha'])
    buf=request(API+'artifacts/'+str(int(a['id']))+'/zip',auth,limit=80000000,artifact=True)
    return num,unpack(buf,a['digest'])

def healthy():
    try:
        d=json.loads(request('http://127.0.0.1:8080/healthz'))
        return d['status']=='ok' and d['database']=='ok'
    except Exception:
        return False

def restart():
    subprocess.run(['systemctl','restart','rackward.service'],check=True,timeout=50)
    for _ in range(15):
        time.sleep(2)
        if healthy():
            return
    raise RuntimeError('Service unavailable')

def install(num,binary):
    check(healthy(),'Current service unhealthy')
    check(shutil.disk_usage(BIN.parent).free>len(binary)*3+50000000)
    old=BIN.read_bytes()
    if old!=binary:
        save(STATE/'previous',old)
        save(BIN,binary,0o755)
        try:
            restart()
        except Exception:
            save(BIN,old,0o755)
            restart()
            raise RuntimeError('Restored previous binary')
    save(STATE/'run',str(num).encode())

def update():
    SIGNAL.unlink(missing_ok=True)
    status=RUN/'update.json'
    report(status,busy=True,message='Checking GitHub Actions…')
    try:
        new=latest()
        if new:
            install(*new)
        report(status,busy=False,message='Installed build '+str(new[0]) if new else 'Already current')
    except Exception as e:
        msg='Update failed · '+type(e).__name__
        if isinstance(e,urllib.error.HTTPError):
            msg+=' '+str(e.code)
        report(status,busy=False,message=msg)
        print(msg)
        raise SystemExit(1)

def setup():
    os.umask(0o077)
    token=getpass.getpass('GitHub Actions read token (Enter skips): ').strip()
    if token:
        save(CONF/'github',token.encode())
    url=input('Wazuh API https://hostname:55000 (Enter skips): ').strip().rstrip('/')
    if url:
        check(re.fullmatch(r'https://[A-Za-z0-9.-]+(:[0-9]+)?',url),'HTTPS address required')
        user=input('Wazuh API read-only user: ').strip()
        pw=getpass.getpass('Wazuh API password: ')
        ca=input('Local CA PEM path (Enter for system trust): ').strip() or None
        check(user and pw and (not ca or Path(ca).is_file()))
        save(CONF/'wazuh',json.dumps(dict(url=url,user=user,password=pw,ca=ca)).encode())
    subprocess.run(['systemctl','restart','rackward-lab-init.service'],check=True)
    subprocess.run(['systemctl','start','rackward-lab.path'],check=True)
    if (CONF/'wazuh').exists():
        subprocess.run(['systemctl','start','rackward-sensor.service'])

if __name__=='__main__':
    {'update':update,'poll':poll,'setup':setup}[sys.argv[1]]()
