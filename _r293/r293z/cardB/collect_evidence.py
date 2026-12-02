# -*- coding: utf-8 -*-
"""R293Z-CardB 重新取证：一次运行输出 gate sha/行数/C20 行/可 FAIL 行/现态门禁。"""
import io,os,hashlib,subprocess,re
ROOT=os.path.abspath(os.path.join(os.path.dirname(__file__),'..','..','..'))
GATE=os.path.join(ROOT,'lead','next_re_20261117_r14','check_disc.py')
data=open(GATE,'rb').read()
lines=data.decode('utf-8','replace').splitlines()
print('gate_sha256',hashlib.sha256(data).hexdigest())
print('gate_lines',len(lines))
print('--- C20 / realpath / inode lines ---')
for i,l in enumerate(lines,1):
    if re.search(r'C20|realpath|st_ino|os\.stat|islink|samefile|inode',l):
        print(f'{i}|{l[:200]}')
print('--- fail-able append lines ---')
for i,l in enumerate(lines,1):
    if 'fails.append' in l:
        print(f'{i}|{l.strip()[:200]}')
print('--- live gate ---')
p=subprocess.run(['python3',GATE],cwd=ROOT,capture_output=True,text=True)
print('live_exit',p.returncode)
for l in (p.stdout+p.stderr).splitlines():
    if l.lstrip().startswith('FAIL ') or '[exit ' in l:
        print('LIVE',l.strip())
