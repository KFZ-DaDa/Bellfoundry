"""Replay one date with three knowledge cutoffs on the fourth release.

This operator client uses a fresh private Docker service. The advisory and
all observations are fictional. No live network address or account is needed.
"""
import argparse
import json
from pathlib import Path

from experience import Client, runner


def ask_again(c, trace=print, observe=None):
    """Check the precise reports as they arrive, again at the end and after a reload."""
    c.start([('works', [0], 5)])
    c.install('works', 90, True)
    c.report('works', 2)
    assert c.plan(8, 0) == []
    archive = {}

    def at(known=None):
        query = '?as_of=8' + ('' if known is None else '&known=' + str(known))
        return c.ask('/summary' + query), c.ask('/exposures' + query)

    def keep(day, risk, overdue, exploited):
        summary, detail = at()
        assert summary['day'] == 8
        assert (summary['risk'], summary['overdue'], summary['exploited_open']) == (
            risk, overdue, exploited)
        items = detail['exposures']
        assert len(items) == int(risk > 0)
        if items:
            item, = items
            assert item['deployment_id'] == 'works' and item['advisory_id'] == 'alert-works'
            assert item['opened_day'] == 0 and item['fix_by'] == 7 and item['overdue']
        archive[day] = (summary, detail)
        for k, v in archive.items():
            assert at(k) == v
        trace(f'Day 8 as known on day {day:2d}    risk {risk:6,d}    open {len(items)}')

    keep(8, 2250, 1, 0)
    c.ask('/advisories/alert-works/exploited', 'feed', dict(day=10, since=4))
    keep(10, 22500, 1, 1)
    # Stamp the arrival horizon before delivering the scan dated day 7.
    assert c.plan(12, 0) == []
    c.report('works', 7, '1.1.0')
    keep(12, 0, 0, 0)

    def check():
        for k in range(8, 13):
            assert at(k) == archive[k - k % 2]
        assert at() == archive[12]
        assert c.ask('/summary')['risk'] == 0
        assert c.ask('/summary?as_of=6')['risk'] > 0
        assert c.ask('/summary?as_of=7')['risk'] == 0

    check()
    if observe is not None: observe(c, 'before')
    c.ask('/_test/import', None, c.ask('/_test/export', None), 204)
    check()
    if observe is not None: observe(c, 'after')
    trace('Restore matched all five cutoffs on both endpoints, including unchanged days.')
    return [dict(as_of=8, known=k, risk=s['risk'], open=len(d['exposures']))
            for k, (s, d) in archive.items()]


def run(rev, browser=False, port=0, pause=input):
    with runner.service(4, rev) as (origin, _):
        c = Client(origin)
        c.tokens['ops'] = 'bell-demo'
        result = ask_again(c)
        if browser:
            import show
            with show.display(origin, port):
                pause('Inspect the restored fleet. Press Enter to discard this instance. ')
        return result


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('Run without Python optimization')
    parser = argparse.ArgumentParser()
    parser.add_argument('--browser', action='store_true')
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    release = json.loads((here / 'releases.json').read_text('utf8'))['releases'][3]
    runner.REPO = here.parent
    for ref in ('HEAD', release['commit']):
        assert runner.git(runner.REPO, 'rev-parse', ref + ':stage-4').decode().strip() == release['tree']
    run(release['commit'], args.browser)
