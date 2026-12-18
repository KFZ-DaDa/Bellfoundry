"""Replay two observations from the presentation on the released service.

Requires the complete Git history and Docker Engine on Linux. Uses HTTP against
a new private container. Refuses arbitrary service addresses. No event kit,
credentials or external accounts required. This is an operator demo client,
separate from the room-authored service, tests and planner.
"""
import json
from pathlib import Path
import re
from urllib.request import Request, build_opener, ProxyHandler
from uuid import uuid4
import measure_quarter as runner


class Client:
    def __init__(self, origin):
        self.origin=origin
        self.net=build_opener(ProxyHandler({}))
        self.tokens={k:uuid4().hex for k in ('team','ops','feed','scanner')}

    def ask(self,path,role='ops',body=None,expect=200):
        headers={'Content-Type':'application/json'}
        if role:
            headers['Authorization']='Bearer '+self.tokens[role]
            if body is not None:headers['Idempotency-Key']=uuid4().hex
        data=None if body is None else json.dumps(body).encode('utf8')
        req=Request(self.origin+path,data=data,headers=headers)
        with self.net.open(req,timeout=10 if path.startswith('/_test/') else 1) as res:
            if res.status!=expect:raise RuntimeError((path,expect,res.status))
            raw=res.read()
        if raw:return json.loads(raw)

    def start(self,assets):
        reset={'teams':[{'team_id':'demo','token':self.tokens['team']}],
            'deployments':[dict(deployment_id=d,team_id='demo',windows=w,criticality=k)
                           for d,w,k in assets]}
        reset.update({r+'_token':self.tokens[r] for r in ['ops','scanner','feed']})
        self.ask('/_test/reset',None,reset,204)

    def report(self,name,day,version='1.0.0'):
        self.ask('/deployments/'+name+'/scans','scanner',
            dict(day=day,packages=[dict(package=name,version=version)]))

    def install(self,name,rating,new):
        for ver in ('1.0.0','1.1.0') if new else ('1.0.0',):
            self.ask('/releases','feed',dict(package=name,day=0,version=ver),201)
        self.report(name,0)
        self.ask('/advisories','feed',dict(advisory_id='alert-'+name,package=name,
            ranges=[{'introduced':'1.0.0','fixed':'1.1.0'}],severity=rating,likelihood=0,day=0),201)

    def plan(self,day,n):
        return self.ask('/plans','ops',dict(day=day,slots=n),201)['plan']['upgrades']

    def step(self,day):
        steps=self.plan(day,1)
        for row in steps:
            assert row['deployment_id']==row['package'] and row['version']=='1.1.0'
            self.report(row['deployment_id'],day,row['version'])
        return [a['deployment_id'] for a in steps],self.ask('/summary')['risk']


def recovery(c):
    c.start([('works',[0],5)])
    c.install('works',90,False)
    c.report('works',2)
    assert c.plan(8,0)==[]
    def read():
        risk=c.ask('/summary')
        item,=c.ask('/exposures')['exposures']
        return {k:risk[k] for k in ['day','risk','overdue']} | {
            'fix_by':item['fix_by'],'detail_overdue':item['overdue']}
    before=read()
    c.ask('/_test/import',None,c.ask('/_test/export',None),204)
    after=read()
    print('Day 8, before restore',before)
    print('Day 8, after restore ',after)
    assert before==after==dict(day=8,risk=90*5*5,overdue=1,fix_by=7,detail_overdue=True)
    return {'before':before,'after':after}


def windows(c):
    c.start([('daily',list(range(7)),1),('weekly',[0],1)])
    c.install('daily',90,True)
    c.install('weekly',60,True)
    assert c.ask('/summary')['risk']==150
    steps=[]
    for day in range(7):
        chosen,loss=c.step(day)
        print('Day',day,'upgraded',chosen,'remaining risk',loss)
        steps.append(dict(day=day,upgraded=chosen,risk=loss))
    total=sum(x['risk'] for x in steps)
    print('Seven-day loss',total,'/ daily first',7*60,'/ weekly first',90)
    return {'days':steps,'loss':total,'daily_first':420,'weekly_first':90}


def replay(commit):
    if not re.fullmatch('[a-f0-9]{40}',commit):raise ValueError('Invalid SHA')
    with runner.service(1,commit) as (origin,_):
        return dict(commit=commit,recovery=recovery(Client(origin)),windows=windows(Client(origin)))


if __name__=='__main__':
    if not __debug__:raise RuntimeError('Run without Python optimization')
    here=Path(__file__).resolve().parent
    first=json.loads((here/'releases.json').read_text('utf8'))['releases'][0]
    runner.REPO=here.parent
    rev=first['commit']
    assert runner.git(runner.REPO,'rev-parse','HEAD:stage-1').decode().strip()==first['tree']
    assert runner.git(runner.REPO,'rev-parse',rev+':stage-1').decode().strip()==first['tree']
    replay(rev)
