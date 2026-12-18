"""Revisit one performance finding across the exact Git trees in room four.

This operator measurement supplies no service code. Four fresh containers per
revision in balanced order. Uses the identical seat-authored test file in all
builds. The revision labels are prefixes of public Git object IDs.
"""
from __future__ import annotations
import argparse, json, re, statistics, subprocess, sys
from pathlib import Path
import measure_quarter as runner

REVISIONS=('9400daf','35deba8','2793dcd','b8ce386')
ORDERS=((0,1,3,2),(1,2,0,3),(2,3,1,0),(3,0,2,1))
PROBE='test_gauge_backfill.py'
def one(revision):
    data=runner.git(runner.REPO,'archive','--format=tar',revision+':stage-4')
    unpack=('import tarfile,os,sys; '
            't=tarfile.open(fileobj=sys.stdin.buffer,mode="r|*"); '
            't.extractall(path=".",filter="data"); t.close(); '
            'os.execv(sys.executable,[sys.executable,"-B",*sys.argv[1:]])')
    cmd=['docker','run','--rm','--network=none','--cpus=2','--memory=3g',
         '--read-only','--user','65532:65532','--security-opt=no-new-privileges',
         '--cap-drop=ALL','--tmpfs','/tmp:rw,nosuid,mode=1777,size=512m',
         '--workdir','/tmp','-i','python:3.12-slim','python','-B','-c',unpack,
         PROBE,'--days','180','--cpu']
    p=subprocess.run(cmd,input=data,capture_output=True,timeout=240)
    log=p.stdout.decode('utf8')
    if p.returncode and 'Local timing exceeded' not in p.stderr.decode('utf8',errors='replace'):
        raise RuntimeError('The probe did not finish. Check Docker and the selected revision.')
    assert '54,051 writes, 180 days,' in log
    assert log.count('passed 49 summary and page pairs')==2
    def read(label):
        match=re.search('(?m)^'+re.escape(label)+r'([0-9.]+)s',log)
        assert match,label
        return float(match[1])
    return dict(commit=revision,writing_events=54051,checked_pairs=98,
                import_seconds=read('max /_test/import '),cpu_seconds=read('in-memory import '),
                restart_seconds=read('restart '),within_time=not p.returncode)

def compare():
    revs=[runner.git(runner.REPO,'rev-parse',p+'^{commit}').decode().strip() for p in REVISIONS]
    assert all(h.startswith(p) for h,p in zip(revs,REVISIONS))
    blobs={runner.git(runner.REPO,'rev-parse',r+':stage-4/'+PROBE).strip() for r in revs}
    if len(blobs)!=1:raise ValueError('The comparison requires an identical probe')
    for h in revs:
        assert runner.git(runner.REPO,'merge-base',h,revs[-1]).decode().strip()==h
    result=[]
    for order in ORDERS:
        for k in order:
            sample=one(revs[k])
            result.append(sample)
            print(f"{revs[k][:8]}   HTTP import {sample['import_seconds']:.4f} s   CPU {sample['cpu_seconds']:.3f} s   98 pairs pass",flush=True)
    for h in revs:
        r=[i for i in result if i['commit']==h]
        for key in ('import_seconds','cpu_seconds'):
            values=[i[key] for i in r]
            print(h[:8],key,'median',round(statistics.median(values),5),'range',min(values),max(values))
    return dict(probe_blob=blobs.pop().decode(),samples=result)

if __name__=='__main__':
    if not __debug__:raise RuntimeError('Use Python with assertions enabled')
    p=argparse.ArgumentParser()
    p.add_argument('--out',type=Path,help='Optional new JSON report outside the repository')
    opt=p.parse_args()
    here=Path(__file__).resolve().parent
    if (here/'releases.json').exists():runner.REPO=here.parent
    if opt.out and (opt.out.exists() or opt.out.resolve().is_relative_to(runner.REPO.resolve())):
        p.error('Choose a new report path outside the repository')
    report=compare()
    if opt.out:
        with opt.out.open('x',encoding='utf8') as dest:
            json.dump(report,dest,indent=2)
            dest.write('\n')
