"""Create the Bellfoundry seats in an already authenticated Band 0.6.3 profile.
Default: print commands. --check compares options to the installed CLI's help.
--probe also requests a provider dry run. --create registers three seats.
No mode sends work, switches accounts or pushes a repository.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROLES = {
    'Foreman': 'Coordinates delivery, contributes and integrates.',
    'Smith': 'Builds a production slice and demonstrates behavior.',
    'Gauge': 'Independently tests the integrated revision and reports findings.',
}
DISABLE = ('create_hosted_agents', 'manage_agent_runtimes', 'manage_teams',
           'create_chats', 'rename_chats', 'send_as_owner', 'manage_chat_people',
           'manage_folders', 'delete_folders', 'integrations', 'provider_programs',
           'routines', 'contacts')


def recipe(role, owner, work, mandates):
    handle = role.lower()
    source = (mandates / (handle + '.md')).resolve(strict=True)
    head = dict(line.split(': ', 1) for line in source.read_text(encoding='utf-8').splitlines()[:3])
    if head.keys() != {'Harness','Model','Effort'} or head['Harness'] != 'Codex':
        raise ValueError(f'Check {handle} header')
    target = owner + '/' + handle
    config = ['model_reasoning_effort=' + head['Effort'], 'memories.generate_memories=false',
              'memories.use_memories=false', 'features.multi_agent=false']
    flags = [item for value in config for item in ('--spawn-arg=-c', '--spawn-arg=' + value)]
    common = ['--runtime-auth','subscription','--runtime-model',head['Model'],
              '--runtime-effort',head['Effort'],'--runtime-approval','never',
              '--runtime-sandbox','workspace-write','--runtime-web-search','false']
    off = DISABLE + (() if role == 'Foreman' else ('manage_chat_agents',))
    return [
        ['agent','create','--session','bellfoundry-'+handle,'--name',role,'--handle',handle,
         '--description',ROLES[role],'--cwd',str(work),'--transport','codex-app-server',
         *common,'--git-author-name',role,'--git-author-email',handle+'@example.invalid',
         '--instructions-file',str(source),'--json'],
        ['agent','skills','none','--as',target],
        ['agent','access','set','--as',target,'--chats','own',
         *(x for grant in off for x in ('--grant',grant+'=off'))],
        ['runtime','template','set','--as',target,*common,*flags]
    ]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('working_directory',type=Path)
    p.add_argument('--owner',required=True,help='your Band handle, no @ prefix')
    p.add_argument('--mandates',type=Path,default=Path(__file__).resolve().parents[1]/'mandates')
    group = p.add_mutually_exclusive_group()
    group.add_argument('--check',action='store_true')
    group.add_argument('--probe',action='store_true')
    group.add_argument('--create',action='store_true')
    args = p.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9_.-]+',args.owner):
        p.error('Invalid owner handle')
    work = args.working_directory.resolve(strict=True)
    if not work.is_dir():
        p.error('Working directory required')
    commands = {role:recipe(role,args.owner,work,args.mandates) for role in ROLES}
    if not (args.create or args.check or args.probe):
        import shlex
        quote = subprocess.list2cmdline if os.name == 'nt' else shlex.join
        for steps in commands.values():
            for step in steps:
                print(quote(['band',*step]))
        return

    exe = shutil.which('band')
    if not exe:
        p.error('Put Band CLI on PATH')

    clean={k:v for k,v in os.environ.items() if not
           k.startswith(('CODEX_', 'OPENAI_', 'GITHUB_', 'GH_', 'ANTHROPIC_'))}
    def invoke(cmd):
        proc = subprocess.run([exe,*cmd],cwd=work,encoding='utf-8',errors='replace',
                              capture_output=True,timeout=155,env=clean)
        if proc.returncode:
            raise SystemExit('Band failed at '+' '.join(cmd[:2])+'. Check the selected profile and CLI version.')
        return proc.stdout

    help_cache={}
    for role,steps in commands.items():
        for cmd in steps:
            root=tuple(cmd[:next(j for j,x in enumerate(cmd) if x.startswith('--'))])
            if root not in help_cache:
                help_cache[root]=invoke([*root,'--help'])
            for flag in {x.split('=')[0] for x in cmd if x.startswith('--')}:
                if flag not in help_cache[root]:
                    raise SystemExit(f"Check {' '.join(root)} for {flag}")
        print(role,'mandate header and option names checked')
        if args.probe:
            # 0.6.3 rejects --instructions-file in a dry run.
            create=steps[0]
            j=create.index('--instructions-file')
            flags=[x for x in steps[-1] if x.startswith('--spawn-arg=')]
            check=json.loads(invoke([*create[:j],*create[j+2:],*flags,'--dry-run']))
            if check.get('ok') is False or check.get('error') or check.get('created'):
                raise SystemExit(f'{role} dry run unsuccessful')
            print(role,'provider probe accepted')
    if not args.create:
        return
    profile = json.loads(invoke(['whoami','--json']))
    if profile['handle'].lstrip('@') != args.owner:
        raise SystemExit('Wrong active profile')
    current = invoke(['list']).lower()
    if any(role.lower() in current for role in ROLES):
        raise SystemExit('Use a fresh profile or inspect the existing seats. This never replaces them.')
    for role,steps in commands.items():
        for step in steps:
            invoke(step)
        print(role,'registered. Verify effective effort in a fresh practice room.')


if __name__ == '__main__':
    main()
