"""Optional operator demo. Seven fictional deployments on the frozen second release.

Run python3 -B factory/show.py to see the decisions, or add --browser to inspect
the service before and after the upgrade. The browser can only read this instance.
Nothing from this client is added to the Docker build context.
"""
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit
import argparse,json
import experience as demo
from experience import runner

# Four Heron installations share the same fix. The Reserve is frozen on day 8.
FLEET={'central':('heron',4),'forge':('heron',3),'quay':('heron',2),
       'reserve':('heron',1),'station':('wren',2),'beacon':('crane',1),'arcade':('plain',3)}
GROUPS={'heron':('1.9','2.0',80),'wren':('2.1.0-rc.1','2.1.0',90),
        'crane':('1.2~rc1','1.2',45),'plain':('1.3.8','1.3.9',55)}

def scan(c,dep,day,ver):
    c.ask('/deployments/'+dep+'/scans','scanner',dict(day=day,packages=[
        dict(ecosystem=FLEET[dep][0],package='relay',version=ver)]))

def before(c):
    c.start([(name,list(range(7)),weight) for name,(_,weight) in FLEET.items()])
    for eco,(old,new,severity) in GROUPS.items():
        fields=dict(ecosystem=eco,package='relay',day=0)
        for v in (old,new):
            c.ask('/releases','feed',dict(**fields,version=v),201)
        c.ask('/advisories','feed',dict(**fields,advisory_id='notice-'+eco,severity=severity,
              likelihood=0,ranges=[dict(introduced=old,fixed=new)]),201)
    for name,(eco,_) in FLEET.items():scan(c,name,0,GROUPS[eco][0])
    c.ask('/freezes','ops',{'deployment_id':'reserve','from':8,'until':9,'day':0},201)
    c.ask('/advisories/notice-heron/exploited','feed',dict(day=8))
    first=c.ask('/summary')
    print('Before              ',first,flush=True)
    assert first['day']==8 and first['risk']==9110 and first['exploited_open']==4
    return first

def after(c,first):
    work=c.plan(8,1)
    print('One slot selected   ',[(r['deployment_id'],r['ecosystem'],r['package'],r['version']) for r in work])
    assert sorted(r['deployment_id'] for r in work)==['central','forge','quay']
    assert all(r['ecosystem']=='heron' and r['package']=='relay' for r in work)
    for r in work:scan(c,r['deployment_id'],8,r['version'])
    end=c.ask('/summary')
    print('After returned scans',end,flush=True)
    remaining=c.ask('/exposures?ecosystem=heron')['exposures']
    assert [r['deployment_id'] for r in remaining]==['reserve']
    assert end['risk']==1910 and end['exploited_open']==1
    print('Risk removed        ',first['risk']-end['risk'],flush=True)
    return end

@contextmanager
def display(origin,port):
    """Forward GETs to this disposable service on the local Docker bridge.
    Preserve the response body. Forward only the public demo credential.
    """
    dest=urlsplit(origin)
    assert dest.scheme=='http' and dest.port==8080
    class Reader(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            p=urlsplit(self.path)
            expected='127.0.0.1:'+str(self.server.server_port)
            landing=self.path=='/dashboard'
            if (self.headers.get('Host')!=expected or p.netloc or p.scheme or
                not p.path.startswith('/') or p.path.startswith('/_') or
                '..' in p.path or '%' in p.path or
                (not landing and self.headers.get('Sec-Fetch-Site')=='cross-site')):
                self.send_error(403)
                return
            conn=HTTPConnection(dest.hostname,dest.port,timeout=4)
            try:
                key=self.headers.get('Authorization','')
                head={'Authorization':key} if not landing and key=='Bearer bell-demo' else {}
                conn.request('GET',self.path,headers=head)
                r=conn.getresponse()
                data=r.read()
                self.send_response(r.status)
                for k,v in r.getheaders():
                    if k.lower() not in ('transfer-encoding','content-length','server','date','connection',
                                         'content-encoding','keep-alive','access-control-allow-origin'):
                        self.send_header(k,v)
                self.send_header('Content-Length',str(len(data)))
                self.send_header('X-Frame-Options','DENY')
                self.end_headers()
                self.wfile.write(data)
            finally:conn.close()
    with ThreadingHTTPServer(('127.0.0.1',port),Reader) as srv:
        t=Thread(target=srv.serve_forever,daemon=True)
        t.start()
        try:
            print(f'http://127.0.0.1:{srv.server_port}/dashboard   Public demo value: bell-demo',flush=True)
            yield
        finally:
            srv.shutdown()
            t.join()

def run(rev,browser,port,pause=input):
    with runner.service(2,rev) as (origin,_):
        client=demo.Client(origin)
        client.tokens['ops']='bell-demo'
        initial=before(client)
        if browser:
            with display(origin,port):
                pause('Open the fleet and choose heron. Press Enter here to use one slot. ')
                after(client,initial)
                pause('Refresh the page. Press Enter here to discard the instance. ')
        else:
            after(client,initial)

if __name__=='__main__':
    if not __debug__:raise RuntimeError('Run without Python optimization')
    ap=argparse.ArgumentParser()
    ap.add_argument('--browser',action='store_true')
    ap.add_argument('--port',type=int,default=0)
    args=ap.parse_args()
    here=Path(__file__).resolve().parent
    release=json.loads((here/'releases.json').read_text('utf8'))['releases'][1]
    runner.REPO=here.parent
    for ref in ('HEAD',release['commit']):
        assert runner.git(runner.REPO,'rev-parse',ref+':stage-2').decode().strip()==release['tree']
    run(release['commit'],args.browser,args.port)
