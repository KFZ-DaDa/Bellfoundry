"""Play new synthetic quarters through HTTP using the published event simulator.

Run on Linux with the event Python environment and local Docker Engine.
Builds only the requested release. Never points at a pre-existing database.
"""
import argparse, importlib, ipaddress, json, os, re, subprocess, sys, time
from pathlib import Path
from urllib.request import ProxyHandler,build_opener
from contextlib import contextmanager
from uuid import uuid4

ROOT=Path(__file__).resolve().parent
KIT=ROOT/'kit'
REPO=ROOT/'studio'/'workshop'
LOCAL=ROOT/'local'
SHA='eaa253c6a54a2c5bb65bc094519f5508f76f1979'
for name in ('ALL_PROXY','HTTP_PROXY','HTTPS_PROXY','all_proxy','http_proxy','https_proxy'):
    os.environ.pop(name,None)

def run(*a,data=None,limit=80):
    r=subprocess.run(a,input=data,capture_output=True,timeout=limit)
    if r.returncode:
        print(r.stderr.decode(errors='replace')[-560:],file=sys.stderr)
        raise RuntimeError('failed: '+' '.join(str(x) for x in a[:2]))
    return r.stdout

def git(repo,*a):
    return run('git','--no-replace-objects','-c',f'safe.directory={repo}','-C',str(repo),*a)

def docker(*a,**kw):
    return run('docker',*a,**kw).decode().strip()

def verify(n):
    if PUBLISHED:
        rows=json.loads((REPO/'factory'/'releases.json').read_text('utf8'))['releases']
        seal=dict(head=rows[n-1]['commit'],trees={str(n):rows[n-1]['tree']})
    else:
        seal=json.loads((LOCAL/f'closed-{n}.json').read_text())
    commit=seal['head']
    if not re.fullmatch('[0-9a-f]{40}',commit):raise ValueError('Bad revision')
    if git(KIT,'rev-parse','HEAD').decode().strip()!=SHA:raise ValueError('Check kit revision')
    if git(KIT,'diff','--name-only','HEAD','--','challenges/exposure/test').strip():
        raise ValueError('Modified simulator checkout')
    for i,h in seal['trees'].items():
        assert git(REPO,'rev-parse',f'HEAD:stage-{i}').decode().strip()==h
        assert git(REPO,'rev-parse',f'{commit}:stage-{i}').decode().strip()==h
    return commit

@contextmanager
def service(n,commit):
    name=f'bf-audit-{n}-'+uuid4().hex[:10]
    ctx=git(REPO,'archive','--format=tar',commit+':stage-'+str(n))
    assert len(ctx)<1024**3
    docker('build','--quiet','--tag',name,'-',data=ctx,limit=420)
    try:
        net=docker('network','create','--internal',name)
        try:
            cid=docker('run','--detach','--network',name,'--cpus=2','--memory=3g',
                 '--env','PORT=8080','--name',name,name)
            try:
                ip=docker('inspect','-f','{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',cid)
                assert ipaddress.ip_address(ip).is_private
                url=f'http://{ip}:8080'
                client=build_opener(ProxyHandler({}))
                begin=time.perf_counter()
                while time.perf_counter()-begin<60:
                    try:
                        with client.open(url+'/health',timeout=.65) as r:
                            if r.status==200:break
                    except OSError:
                        time.sleep(.2)
                else:raise RuntimeError('service not reachable from WSL internal bridge')
                yield url,round((time.perf_counter()-begin)*1000,2)
            finally:docker('rm','-f',cid)
        finally:docker('network','rm',net)
    finally:docker('image','rm',name)

def observe(w,n,url,seed,profile,scale):
    kw=dict(scale)
    if profile:kw['profile']=profile
    quarter=w.make_quarter(seed,**kw)
    http=w.Http(url)
    daily=[]
    t=time.perf_counter()
    data={'seed':seed,'profile':profile,'dimensions':scale,'days_expected':len(quarter['days']),'audited':False}
    try:
        world=w.World(quarter,http,n)
        while not world.finished():
            prior=http.calls
            loss0=world.result.loss
            world.step()
            daily.append([world.result.days,world.result.loss-loss0,http.calls-prior])
        w.audit(world)
        data.update(audited=True,loss=world.result.loss)
    except Exception as e:
        # Never store request payloads or output simulator tokens.
        data['failure']=type(e).__name__
        data['at_day']=len(daily)
        print('Audit error',type(e).__name__,str(e)[:135],flush=True)
    finally:
        data.update(calls=http.calls,max_ms=round(http.slowest*1000,2),elapsed=round(time.perf_counter()-t,3))
        http.close()
    print(json.dumps(data),flush=True)
    data['daily']=daily
    return data

PUBLISHED=False

def main():
    global PUBLISHED,KIT,REPO,LOCAL
    p=argparse.ArgumentParser()
    p.add_argument('stage',type=int,choices=[1,2,3,4])
    p.add_argument('--kit',type=Path,help='Path to the pinned event kit for a public replay')
    p.add_argument('--out',type=Path,help='Output directory outside the checkout')
    p.add_argument('--max-size',action='store_true')
    p.add_argument('--start-profile',help='Start at this named public profile, then cycle in simulator order')
    p.add_argument('--seeds',type=int,nargs='+',default=[31337,42971,71663])
    args=p.parse_args()
    n=args.stage
    PUBLISHED=(ROOT/'releases.json').is_file()
    if PUBLISHED:
        if not args.kit or not args.out:p.error('Supply --kit and --out')
        REPO=ROOT.parent
        KIT=args.kit.resolve(strict=True)
        LOCAL=args.out.resolve()
        if LOCAL.is_relative_to(REPO) or LOCAL.is_relative_to(KIT):
            p.error('Write the report outside the repository and kit')
    elif args.kit or args.out:
        p.error('Run from the full published repository with factory/releases.json')
    commit=verify(n)
    if not PUBLISHED and 'testing ' in (LOCAL/'bench.status').read_text():
        raise SystemExit('Shared worker busy')
    out=LOCAL/'measurements'
    out.mkdir(exist_ok=True,parents=True)
    result=out/f'stage-{n}-{commit[:8]}-{time.time_ns()}.json'
    sys.path.insert(0,str(KIT/'challenges'/'exposure'/'test'))
    w=importlib.import_module(f'world_{n}')
    profiles=list(w.PROFILES) if n>=3 else [None]
    if args.start_profile is not None:
        if args.start_profile not in profiles:p.error('Unknown profile for this stage')
        pos=profiles.index(args.start_profile)
        profiles=profiles[pos:]+profiles[:pos]
    report={'kit':SHA,'stage':n,'commit':commit,'runs':[],'start_profile':args.start_profile}
    print('Closed stage',n,commit[:12],'output',result.name,flush=True)
    with service(n,commit) as (url,ready):
        report['ready_ms']=ready
        for idx,seed in enumerate(args.seeds):
            profile=profiles[idx%len(profiles)]
            dims=w.largest(profile) if args.max_size else {}
            dims={k:v for k,v in dims.items() if k!='profile'}
            record=observe(w,n,url,seed,profile,dims)
            report['runs'].append(record)
            result.write_text(json.dumps(report,indent=2),encoding='utf8')
            if not record['audited']:break
    assert verify(n)==commit
    sys.exit(0 if all(x['audited'] for x in report['runs']) else 1)

if __name__=='__main__':main()
