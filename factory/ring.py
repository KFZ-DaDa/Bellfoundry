"""Repeat the 29 versus 30 boundary on the frozen third release.

This is an operator-authored demonstration of the cycle that Gauge tested.
One synthetic deployment, thirty packages, and one open exposure. No traffic
leaves the internal Docker bridge. No external service address is accepted.
"""
from pathlib import Path
import argparse,json
import experience as demo
from experience import runner

def try_cycle(c):
    names=[f'wheel-{i:02d}' for i in range(30)]
    c.start([('train',list(range(7)),5)])
    for i,p in enumerate(names):
        for major in (1,2):
            v=f'{major}.0.0'
            permitted=dict(introduced=v,fixed=f'{major+1}.0.0')
            c.ask('/releases','feed',dict(day=0,ecosystem='wren',package=p,version=v,
                requires=[dict(package=names[(i+1)%len(names)],range=permitted)]),201)
    def install(day,items):
        c.ask('/deployments/train/scans','scanner',dict(day=day,packages=items))
    def group(major):
        return [dict(package=p,ecosystem='wren',version=f'{major}.0.0') for p in names]
    install(0,group(1))
    c.ask('/advisories','feed',dict(day=0,advisory_id='worn',ecosystem='wren',
            package=names[0],ranges=[dict(introduced='1.0.0',fixed='2.0.0')],
            severity=90,likelihood=0),201)
    first=c.plan(0,29)
    start=c.ask('/summary')
    assert not first and start['risk']==450
    print('Day 0, 29 slots:',len(first),'upgrades. Risk:',start['risk'],flush=True)
    enough=c.plan(1,30)
    assert all(r['deployment_id']=='train' for r in enough)
    changes=sorted(({k:r[k] for k in ('package','ecosystem','version')} for r in enough),
                   key=lambda r:r['package'])
    assert changes==group(2)
    assert c.ask('/summary')['risk']==450
    install(1,changes)
    end=c.ask('/summary')
    assert end['risk']==0
    print('Day 1, 30 slots:',len(changes),'upgrades. Risk after rescan:',end['risk'],flush=True)
    c.ask('/_test/import',None,c.ask('/_test/export',None),204)
    assert c.ask('/summary?as_of=0')==start
    assert c.ask('/summary?as_of=1')==end
    assert c.ask('/deployments/train?as_of=0')['deployment']['packages']==group(1)
    assert c.ask('/deployments/train?as_of=1')['deployment']['packages']==group(2)
    old,=c.ask('/exposures?as_of=0')['exposures']
    assert old['via']==[] and c.ask('/exposures?as_of=1')['exposures']==[]
    print('After restore: both end-of-day snapshots matched. No top-level package in this cycle.')
    return dict(slots=[29,30],upgrades=[len(first),len(changes)],
                risk=[start['risk'],end['risk']],packages=names,restored=True)

def run(rev,browser=False,port=0,pause=input):
    with runner.service(3,rev) as (origin,_):
        c=demo.Client(origin)
        c.tokens['ops']='bell-demo'
        result=try_cycle(c)
        if browser:
            import show
            with show.display(origin,port):
                pause('Compare the latest fleet to day 0. Press Enter to discard the instance. ')
        return result

if __name__=='__main__':
    if not __debug__:raise RuntimeError('Run without Python optimization')
    ap=argparse.ArgumentParser()
    ap.add_argument('--browser',action='store_true')
    args=ap.parse_args()
    here=Path(__file__).resolve().parent
    release=json.loads((here/'releases.json').read_text('utf8'))['releases'][2]
    runner.REPO=here.parent
    for ref in ('HEAD',release['commit']):
        assert runner.git(runner.REPO,'rev-parse',ref+':stage-3').decode().strip()==release['tree']
    run(release['commit'],args.browser)
