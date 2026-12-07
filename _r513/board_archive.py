#!/usr/bin/env python3
"""R513 board archive: move earliest 2 sections (R414,R415) to BOARD_ARCHIVE.md.
All writes use wx backup + sha256/CR assertions + readback.
"""
import os, hashlib, json
ROOT='/home/t628/projects/ra2-campaign-forge/'
BASE=ROOT+'lead/next_re_20261117_r14/'
BK=ROOT+'R17_LEAD_BASELINE/'
SB=BASE+'STATUS_BOARD.md'
BA=BASE+'BOARD_ARCHIVE.md'

def backup(full, tag):
    old=open(full,'rb').read(); h=hashlib.sha256(old).hexdigest()
    name=os.path.basename(full)
    n=1
    while os.path.exists(f'{BK}{name}.r513archive{tag}{n}.bak'): n+=1
    bp=f'{BK}{name}.r513archive{tag}{n}.bak'
    fd=os.open(bp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644); os.write(fd,old); os.close(fd)
    assert hashlib.sha256(open(bp,'rb').read()).hexdigest()==h,(bp,'backup hash')
    return old,h,bp

sb_old,sb_h,sb_bp=backup(SB,'sb')
ba_old,ba_h,ba_bp=backup(BA,'ba')
assert sb_old.count(b'\r')==0 and sb_old.count(b'\n')==262
assert ba_old.count(b'\r')==2952

lines=sb_old.split(b'\n')
# first 8 lines are two sections R414 (1-4) and R415 (5-8), line 9 is blank start of next section
arch=lines[:8]
rest=lines[8:]
assert arch[0].startswith(b'## R414') and arch[4].startswith(b'## R415')
assert rest[0].startswith(b'## R416'), rest[0]
arch_text=b'\n'.join(arch)+b'\n'
# archive: append archived sections, preserving CR count (all LF)
ba_new=ba_old+arch_text
assert ba_new.count(b'\r')==2952
# board: drop the two sections, join rest; rest starts with blank line so keep it
sb_new=b'\n'.join(rest)
assert sb_new.count(b'\r')==0
assert sb_new.count(b'\n')<262

for full,new,h in [(SB,sb_new,sb_h),(BA,ba_new,ba_h)]:
    fd=os.open(full,os.O_WRONLY|os.O_TRUNC); os.write(fd,new); os.close(fd)
    got=open(full,'rb').read(); assert got==new,(full,'readback')

out={'status_board':{'old_lines':sb_old.count(b'\n'),'new_lines':sb_new.count(b'\n'),
      'old_cr':0,'new_cr':0,'backup':sb_bp,'sha256_old':sb_h,'sha256_new':hashlib.sha256(sb_new).hexdigest()},
     'board_archive':{'old_cr':2952,'new_cr':ba_new.count(b'\r'),
      'old_lines':ba_old.count(b'\n'),'new_lines':ba_new.count(b'\n'),
      'backup':ba_bp,'sha256_old':ba_h,'sha256_new':hashlib.sha256(ba_new).hexdigest()},
     'archived_headings':['R414','R415']}
json.dump(out,open(ROOT+'_r513/board_archive.json','w'),indent=2)
for k,v in out.items(): print(k,v)
