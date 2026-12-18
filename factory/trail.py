"""Read-only cross-check of the full Band downloads against the published Git history.

Python 3.11+, Git, no network calls or dependencies. Run in an unshallow clone.
Does not certify provenance or count as the event's harness check.
"""
from __future__ import annotations
import argparse
from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess


def git(root,*args):
    return subprocess.check_output(['git','--no-replace-objects','-C',root,*args],
                                   encoding='utf-8',errors='strict').strip()


def digest(file):
    with file.open('rb') as inp:
        return hashlib.file_digest(inp,'sha256').hexdigest()


def seconds(start,end):
    to_dt=lambda s:datetime.fromisoformat(s.replace('Z','+00:00'))
    return (to_dt(end)-to_dt(start)).total_seconds()


def summarize(file):
    data=json.loads(file.read_text(encoding='utf-8-sig'))
    def moment(m):return datetime.fromisoformat(m['insertedAt'].replace('Z','+00:00'))
    messages=sorted(data['messages'],key=moment)
    agents=[m for m in messages if m['senderType'].lower()=='agent']
    names={m['senderId']:m['senderName'] for m in agents}
    words=[m for m in agents if m['messageType']=='text']
    handoffs=Counter()
    for m in words:
        for key,name in names.items():
            if key!=m['senderId'] and '@[['+key+']]' in str(m['content']):
                handoffs[(m['senderName'],name)]+=1
    start,end=(agents[a]['insertedAt'] for a in (0,-1))
    return dict(scope=data['scope'],events=len(messages),names=sorted(names.values()),
                start=start,end=end,seconds=round(seconds(start,end),3),
                addressed={a+' -> '+b:v for (a,b),v in sorted(handoffs.items())},
                user_text=sum(m['senderType'].lower()=='user' and m['messageType']=='text' for m in messages),
                seat_text=len(words),text=words)


def commit_result(messages, sha, author, subject):
    """Find the author's own Git commit output in the unmodified room array.

    A text mention, a handoff and a tool receipt answer different questions.
    Require both the full SHA and the bracketed Git commit summary with its
    exact subject in one result. Never include the tool content in the index.
    """
    marker=re.compile(r'\b'+re.escape(sha[:7])+r'\] '+re.escape(subject))
    for idx,m in enumerate(messages):
        if (m['senderType'].lower()=='agent' and m['messageType']=='tool_result'
                and m['senderName']==author):
            content=str(m['content'])
            if sha in content and marker.search(content):
                return idx
    return None


def check(root):
    manifest=json.loads((root/'factory'/'releases.json').read_text('utf-8'))
    issues=[]
    for role,sha in manifest['mandates'].items():
        if digest(root/'mandates'/(role+'.md'))!=sha:
            issues.append(role+' mandate differs')
    previous=None
    results=[]
    for i,stamp in enumerate(manifest['releases'],1):
        path=f'stage-{i}'
        log=root/f'room-{i}.json'
        head=stamp['commit']
        if not re.fullmatch('[0-9a-f]{40}',head):
            raise ValueError('Invalid commit')
        if digest(log)!=stamp['download_sha256']:
            issues.append(log.name+' bytes differ from release manifest')
        if git(root,'rev-parse',head+':'+path)!=stamp['tree']:
            issues.append(path+' did not match recorded tree at delivery')
        if git(root,'rev-parse','HEAD:'+path)!=stamp['tree']:
            issues.append(path+' no longer matches delivery')
        if git(root,'log','-1','--format=%H',head+'..HEAD','--',path):
            issues.append(path+' changed after delivery')
        ancestry=set(git(root,'rev-list','HEAD').splitlines())
        if head not in ancestry:
            issues.append(path+' delivery is not in HEAD history')
        if previous and previous not in git(root,'rev-list',head).splitlines():
            issues.append(path+' does not descend from the preceding release')
        current=summarize(log)
        words=current.pop('text')
        by_seat=Counter()
        linked=[]
        span=previous+'..'+head if previous else head
        messages=json.loads(log.read_text('utf-8-sig'))['messages']
        for row in git(root,'log','--reverse','--format=%H%x09%an%x09%s',span,'--',path).splitlines():
            sha,author,subject=row.split('\t',2)
            by_seat[author]+=1
            refs=[m['insertedAt'] for m in words if sha in str(m['content'])]
            linked.append({'commit':sha,'author':author,'first_full_hash_in_text':refs[0] if refs else None,
                           'author_commit_result_index':commit_result(messages,sha,author,subject)})
        current.update(stage=i,commit=head,tree=stamp['tree'],authors=dict(by_seat),
                       hashes_cited=sum(bool(item['first_full_hash_in_text']) for item in linked),
                       commits=linked)
        results.append(current)
        previous=head
    return results,issues


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo',type=Path,default=Path(__file__).resolve().parents[1])
    p.add_argument('--json',action='store_true')
    args=p.parse_args()
    rows,issues=check(args.repo)
    if args.json:
        print(json.dumps(dict(stages=rows,issues=issues),indent=2))
    else:
        for row in rows:
            print('Stage',row['stage'],row['commit'][:12],row['seconds'],'s',
                  '| user texts',row['user_text'],'| agent texts',row['seat_text'])
            print('  Commits by author',row['authors'])
            print('  Full hashes found in seat text',row['hashes_cited'],'of',len(row['commits']))
            print('  Author commit results in Band',
                  sum(x['author_commit_result_index'] is not None for x in row['commits']),
                  'of',len(row['commits']))
            print('  Addressed seat messages',row['addressed'])
        print('Total seconds between first and last agent events across rooms',
              round(sum(r['seconds'] for r in rows),3))
        if not issues:print('Recorded download bytes, mandates and released Git trees match.')
        for problem in issues:print('Review:',problem)
    raise SystemExit(int(bool(issues)))


if __name__=='__main__':
    main()
