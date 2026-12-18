"""A local, serial CI runner for this event only. Run from a trusted checkout.

All application execution is delegated to the official isolated harness.
Only a committed, current, regular-file-only project can be evaluated.
The request carries no commands, filenames, environment or build options.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent
KIT = ROOT/'kit'
WORK = ROOT/'studio'
DATA = WORK/'evidence'
SPOOL = DATA/'queue'
LOCAL = ROOT/'local'
TRACKS = {'toy':'pilot','exposure':'workshop'}
KIT_SHA = 'eaa253c6a54a2c5bb65bc094519f5508f76f1979'
HEARTBEAT = LOCAL/'bench.status'
PORTABLE = '/root/.venvs/df2026/bin/python'


def git(repo,*args):
    return subprocess.check_output(['git','--no-replace-objects','-c','core.fsmonitor=false',
                '-c','core.hooksPath=NUL','-C',repo,*args],stderr=subprocess.DEVNULL,
                timeout=50)


def mark(s):
    info=time.strftime('%H:%M:%S')+' '+s
    print(info,flush=True)
    with (LOCAL/'bench.log').open('a',encoding='utf8') as f:
        f.write(info+'\n')
    HEARTBEAT.write_text(info+'\n',encoding='utf8')


def allowed(folder, root):
    if folder.resolve()!=root.resolve()/folder.name or folder.is_symlink() or folder.is_junction():
        raise ValueError('unsafe path')


def run(request):
    if not isinstance(request,dict) or set(request) != {'track','stage','revision'}:
        raise ValueError('invalid request')
    t,s,r=[request[k] for k in ('track','stage','revision')]
    if not all(isinstance(x,str) for x in (t,s,r)) or t not in TRACKS or (
            not re.fullmatch('[1-4]',s) or not re.fullmatch('[0-9a-f]{40}',r)):
        raise ValueError('unknown track, stage or revision')
    if t=='toy' and s!='1':
        raise ValueError('practice scope')
    folder=WORK/TRACKS[t]
    allowed(folder,WORK)
    if git(KIT,'rev-parse','HEAD').decode().strip()!=KIT_SHA or git(KIT,'status','--porcelain','--untracked-files=no').strip():
        raise ValueError('organizer runner changed')
    if git(folder,'rev-parse','HEAD').decode().strip()!=r:
        return {'code':2,'error':'Candidate is not HEAD. Coordinate the final review hash.'}
    if git(folder,'status','--porcelain').strip():
        return {'code':2,'error':'Working tree is not clean.'}
    run_id=t+'-'+s+'-'+r[:8]+'-'+uuid.uuid4().hex[:6]
    archive=LOCAL/('candidate-'+run_id)
    out=DATA/run_id
    paths=[f'stage-{x}' for x in range(1,int(s)+1)]
    try:
        archive.mkdir()
        entries=git(folder,'ls-tree','-r','-z',r,'--',*paths)
        total_size=0
        for entry in entries.split(b'\0'):
            if not entry:continue
            raw,name=entry.split(b'\t',1)
            mode,kind,obj=raw.decode().split(' ')
            name=name.decode('utf8')
            parts=name.split('/')
            if (mode not in ('100644','100755') or kind!='blob' or
                    parts[0] not in paths or '\\' in name or ':' in name or
                    any(p.lower() in ('.git','..','.','') or p.endswith((' ','.')) for p in parts)):
                raise ValueError('unsupported file type in stage')
            dest=archive/name
            if dest.is_reserved() or not dest.resolve().is_relative_to(archive):
                raise ValueError('invalid path')
            src=folder/name
            # Use the committed blob. Do not run filters or hooks from a worktree.
            size=int(git(folder,'cat-file','-s',obj))
            total_size+=size
            if size>100*1024**2 or total_size>500*1024**2:
                raise ValueError('oversized candidate')
            data=git(folder,'cat-file','blob',obj)
            dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open('xb') as f:
                f.write(data)
        if not (archive/paths[-1]/'Dockerfile').is_file():
            raise ValueError('missing Dockerfile')
        allowed(DATA,WORK)
        if out.exists():
            raise ValueError('duplicate results directory')
        mark('testing '+run_id)
        cmd=['wsl.exe','-d','Ubuntu','--exec',PORTABLE,'-B','-m','harness','run',
             '--track',t,'--repo','../local/'+archive.name,'--stage',s,'--mode','isolated',
             '--out','../studio/evidence/'+run_id]
        proc=subprocess.run(cmd,cwd=KIT,timeout=2350,capture_output=True,
                            encoding='utf-8',errors='replace')
        receipt={'code':proc.returncode,'revision':r,'track':t,'stage':s,
                 'artifacts':'evidence/'+run_id}
        report=out/'report.json'
        if report.exists():
            info=json.loads(report.read_text('utf8'))
            receipt.update({k:info[k] for k in ('stages','claimed_stage','highest_contiguous','state') if k in info})
        else:
            receipt['error']='No report from isolated runner'
            receipt['note']=(proc.stdout+proc.stderr)[-400:]
        return receipt
    finally:
        if archive.exists() and archive.resolve().parent==LOCAL.resolve() and archive.name=='candidate-'+run_id:
            shutil.rmtree(archive)


def main():
    SPOOL.mkdir(exist_ok=True,parents=True)
    allowed(DATA,WORK)
    allowed(SPOOL,DATA)
    mark('available')
    while not (LOCAL/'bench.finish').exists():
        for req in sorted(SPOOL.glob('*.request')):
            if not re.fullmatch('[a-f0-9-]{36}',req.stem) or req.is_symlink():
                continue
            taken=req.with_suffix('.taken')
            try:
                req.rename(taken)
            except OSError:
                continue
            try:
                if taken.stat().st_size>512: raise ValueError('invalid input')
                response=run(json.loads(taken.read_text('utf8')))
            except Exception as e:
                response={'code':2,'error':str(e)[:150] if type(e) is ValueError else type(e).__name__}
            temp=taken.with_suffix('.part')
            with temp.open('x',encoding='utf8') as f:
                json.dump(response,f)
            temp.replace(taken.with_suffix('.result'))
            mark('finished '+req.stem+' '+str(response['code']))
        time.sleep(1.5)
    mark('done')

if __name__=='__main__': main()
