"""Build a stand-alone index of addressed Band messages and Git commits.

Agent text, Git subjects and a measured demonstration are indexed. No service code runs.
Supply a verified releases.json, the corresponding full downloads and an
unshallow checkout. Times in Git and Band use independent clocks.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
try:
    from . import trail
except ImportError:
    import trail

HERE=Path(__file__).resolve().parent

def utc(s):
    t=datetime.fromisoformat(s.replace('Z','+00:00'))
    return t.astimezone(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')

def extract(source,repo):
    info=json.loads((source/'factory'/'releases.json').read_text('utf8'))
    previous=None
    rooms=[]
    for n,stamp in enumerate(info['releases'],1):
        file=source/f'room-{n}.json'
        if trail.digest(file)!=stamp['download_sha256']:
            raise ValueError(f'Room {n} changed since download')
        head=stamp['commit']
        if not re.fullmatch('[0-9a-f]{40}',head):
            raise ValueError('Invalid release identifier')
        path=f'stage-{n}'
        if trail.git(repo,'rev-parse',head+':'+path)!=stamp['tree']:
            raise ValueError(f'Unexpected Git tree for {path}')
        session=json.loads(file.read_text('utf-8-sig'))
        if session['scope']!='full':
            raise ValueError('Use the full session download')
        agents={m['senderId']:m['senderName'] for m in session['messages']
                if m['senderType'].lower()=='agent'}
        roles=sorted(set(agents.values()))
        entries=[]
        for index,record in enumerate(session['messages']):
            if record['messageType']!='text' or record['senderType'].lower()!='agent':
                continue
            text=str(record['content']).strip()
            targets=[]
            for key,agent in agents.items():
                token='@[['+key+']]'
                if token in text and agent!=record['senderName']:
                    targets.append(agent)
                text=text.replace(token,'@'+agent)
            text=re.sub(r'@\[\[[0-9a-f-]{36}\]\]','@operator',text)
            refs=sorted(set(re.findall(r'(?<![0-9a-z])[0-9a-f]{40}(?![0-9a-z])',text)))
            # A 20-page specification should not push the surrounding handoffs
            # out of view. Every excerpt retains its exact array position.
            entries.append(dict(at=utc(record['insertedAt']),role=record['senderName'],
                                to=sorted(set(targets)),index=index,refs=refs,
                                note=text[:1800],cut=len(text)>1800))
        span=previous+'..'+head if previous else head
        rows=trail.git(repo,'log','--reverse','--format=%H%x09%an%x09%cI%x09%s',span,'--',path)
        for row in rows.splitlines():
            sha,role,at,subject=row.split('\t',3)
            if role not in roles:raise ValueError('Review unexpected author in '+path)
            result=trail.commit_result(session['messages'],sha,role,subject)
            entries.append(dict(at=utc(at),role=role,commit=sha,note=subject,to=[],refs=[],result=result))
        entries.sort(key=lambda item:item['at'])
        rooms.append(dict(n=n,roles=roles,events=entries,commit=head,sha=stamp['download_sha256']))
        previous=head
    return rooms

def resolve(rooms,cases):
    """Pin each reading-list point to one exact event. Reject ambiguous labels."""
    for room in rooms:
        room['stories']=[]
        for story in cases:
            if story['room']!=room['n']:continue
            steps=[]
            for point in story['steps']:
                label,who,anchor=point[:3]
                choices=[i for i,e in enumerate(room['events']) if e['role']==who and
                         (e['at'][11:19]==anchor if ':' in anchor and 'commit' not in e
                          else e.get('commit','').startswith(anchor))]
                if len(choices)!=1:
                    raise ValueError((who,anchor,'matched',len(choices)))
                steps.append([label,choices[0],point[3] if len(point)>3 else ''])
            room['stories'].append(dict(title=story['title'],steps=steps))
    return rooms

def build(source,repo,destination,project,stories=None):
    if project and not re.fullmatch(r'[A-Za-z0-9-]+/[\w.-]+',project):
        raise ValueError('Use a GitHub owner and repository')
    if not all(re.fullmatch('[0-9a-f]{40}',r['commit']) for r in
        json.loads((source/'factory'/'releases.json').read_text('utf8'))['releases']):
        raise ValueError('Invalid release identifier')
    cases=json.loads(stories.read_text('utf8')) if stories else []
    rooms=resolve(extract(source,repo),cases)
    dates=None
    captured=source/'factory'/'daybook.json'
    if captured.exists():
        dates=json.loads(captured.read_text('utf8'))
        if len(rooms)!=4 or dates['commit']!=rooms[-1]['commit']:
            raise ValueError('Date readings do not match the indicated release')
        if [(x['day'],x['known']) for x in dates['views']]!=[(d,k) for d in range(13) for k in range(d,13)]:
            raise ValueError('Date readings are incomplete')
    data=json.dumps(dict(project=project,rooms=rooms,dates=dates),separators=(',',':'),ensure_ascii=True)
    safe=data.replace('<',r'\u003c').replace('>',r'\u003e').replace('&',r'\u0026')
    page=(HERE/'lens.html.in').read_text('utf8')
    if page.count('[[DATA]]')!=1:raise ValueError('Invalid template')
    destination.parent.mkdir(exist_ok=True,parents=True)
    destination.write_text(page.replace('[[DATA]]',safe),encoding='utf8',newline='\n')
    print('Indexed',len(rooms),'rooms and',sum(len(r['events']) for r in rooms),'events')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo',type=Path,default=HERE.parent)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--project',default='KFZ-DaDa/Bellfoundry')
    parser.add_argument('--stories',type=Path,default=HERE/'stories.json')
    opt=parser.parse_args()
    build(opt.repo,opt.repo,opt.output,opt.project,opt.stories)
