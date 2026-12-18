"""Record all 91 dated views of the restored demo through the real HTTP service.

Operator exhibit. Python 3.12+, Linux and a local Docker Engine. Reads only the
disposable example built from the recorded stage 4 Git tree. Export only day
numbers, risk and counts. The dashboard and service remain unmodified.
"""
from pathlib import Path
from argparse import ArgumentParser
import json
from known import ask_again, runner, Client

def collect(head):
    results = {}
    def probe(c, phase):
        views = []
        for day in range(13):
            for known in range(day, 13):
                query = '?as_of=%d&known=%d' % (day, known)
                s = c.ask('/summary' + query)
                items = c.ask('/exposures' + query)['exposures']
                assert s['day'] == day and s['open_exposures'] == len(items)
                assert len(items) in (0,1)
                row = {key:s[key] for key in ('day','risk','open_exposures','overdue','exploited_open')}
                assert all(type(v) is int and v >= 0 for v in row.values())
                assert all(row[k] <= len(items) for k in ('overdue','exploited_open'))
                assert row['risk'] == len(items) * 90 * 5 * (5 if row['overdue'] else 1) * (10 if row['exploited_open'] else 1)
                views.append(dict(known=known, **row))
        results[phase] = views
    with runner.service(4,head) as (url,_):
        c = Client(url)
        ask_again(c, observe=probe)
    assert len(results['before']) == 91 and results['before'] == results['after']
    assert [r['risk'] for r in results['after'] if r['day']==8] == [2250,2250,22500,22500,0]
    return dict(commit=head, matching_views=len(results['before']), views=results['after'])

def render(head):
    return json.dumps(collect(head),indent=2,sort_keys=True) + '\n'

if __name__=='__main__':
    if not __debug__:raise RuntimeError('Run with assertions enabled')
    here=Path(__file__).resolve().parent
    runner.REPO=here.parent
    record=json.loads((here/'releases.json').read_text('utf8'))['releases'][3]
    for ref in ('HEAD',record['commit']):
        assert runner.git(runner.REPO,'rev-parse',ref+':stage-4').decode().strip()==record['tree']
    saved=(here/'daybook.json').read_bytes()
    fresh=render(record['commit']).encode()
    if fresh!=saved:raise SystemExit('One or more readings changed')
    print('All 91 views match the index before and after restore. Checked both HTTP endpoints.')
