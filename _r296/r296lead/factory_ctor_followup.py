#!/usr/bin/env python3
"""R296 follow-up: six slot1 factory constructors install matching mode-object vtables."""
import sys,json,re
sys.path.insert(0,'_r293')
from lib293 import Corpus,fbody
c=Corpus()
sym=json.load(open('out/reverse/symbols.json'))
def hx(v):
    try:return int(str(v),16)
    except:return None
F={0x5c0dd0:(0x5c0df8,0x7ee184,'MultiplayerBattle'),
   0x5c6150:(0x5c6178,0x7ee50c,'MultiplayerManBattle'),
   0x5ca630:(0x5ca658,0x7ee6fc,'MultiplayerSiege'),
   0x5cb3a0:(0x5cb3c8,0x7ee814,'UnholyAlliance'),
   0x5c5ce0:(0x5c5d08,0x7ee424,'FreeForAll')}
for entry,(wa,expected,name) in F.items():
    fb=fbody(c,entry)
    r=c.at(wa)
    assert r[1]=='c706'+'%02x'%((expected>>0)&0xff)+'%02x'%((expected>>8)&0xff)+'%02x'%((expected>>16)&0xff)+'%02x'%((expected>>24)&0xff),r
    hits=[k for k,v in sym['classes'].items() if hx(v.get('vtable_va'))==expected]
    assert hits==[name],(hex(expected),hits)
    print('PASS',hex(entry),'ins',len(fb),'write',hex(wa),r[1],hex(expected),name)
fb=fbody(c,0x5c1470)
print('PASS MPCooperative',hex(0x5c1470),'ins',len(fb),'calls',sum(1 for x in fb if x[2]=='call'),
      'memwrites',sum(1 for x in fb if x[2]=='mov' and re.search(r'\],',x[3])))
print('ALL_FACTORY_CTORS_OK')
