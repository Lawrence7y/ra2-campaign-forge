#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87 写入前：在 R17_LEAD_BASELINE 用 wx 独占创建唯一备份，并记录旧 sha256 与 CR。"""
import os, io, hashlib, datetime, json

ROOT='/home/t628/projects/ra2-campaign-forge'
R14=os.path.join(ROOT,'lead','next_re_20261117_r14')
BASE=os.path.join(R14,'R17_LEAD_BASELINE')
TS=datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
TARGETS=[
 ('R14_COMMON', os.path.join(R14,'R14_COMMON.md')),
 ('LEDGER',     os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md')),
 ('LEAD_LOCK',  os.path.join(ROOT,'lead','LEAD_LOCK')),
 ('STATUS_BOARD', os.path.join(R14,'STATUS_BOARD.md')),
]
out=[]
for name,path in TARGETS:
    raw=open(path,'rb').read()
    sha=hashlib.sha256(raw).hexdigest()
    cr=raw.count(b'\r\n')
    lf=raw.count(b'\n')
    bak=os.path.join(BASE,'R87.before_%s_%s.bak'%(name,TS))
    # wx 独占创建
    with open(bak,'xb') as f:
        f.write(raw)
    assert open(bak,'rb').read()==raw, 'backup mismatch'
    rec=dict(name=name,path=path,bak=bak,sha256=sha,crlf=cr,lf=lf,bytes=len(raw))
    out.append(rec)
    print('%-14s bytes=%-8d CRLF=%-5d LF=%-6d sha=%s'%(name,len(raw),cr,lf,sha[:16]))
    print('   backup -> %s (wx 独占创建成功, 回读一致)'%os.path.basename(bak))
json.dump(out,open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'pre_baseline_r87.json'),'w'),indent=1)
print('\n已落盘 pre_baseline_r87.json')
