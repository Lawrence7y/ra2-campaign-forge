# R293 m15: recalc of the three audit findings I must adopt, plus the boundary correction
import sys,re,bisect,struct
sys.path.insert(0,'_r293')
import lib293 as L
c=L.Corpus(); S=L.Strings()
P=F=0
def chk(n,cond,ex=''):
    global P,F
    if cond: P+=1; print('PASS %-60s %s'%(n,ex))
    else: F+=1; print('FAIL %-60s %s'%(n,ex))
def win(s,e):
    lo=bisect.bisect_left(c.i2a,s); hi=bisect.bisect_right(c.i2a,e); return c.ins[lo:hi]

print('== N1 audit is right: 0x5efed6 is not a ret; host extends to 0x5efee0 ==')
seq=[(c.at(a)[2] if c.at(a) else None, c.at(a)[3] if c.at(a) else None) for a in (0x5efed5,0x5efed6,0x5efed7,0x5efed9,0x5efeda,0x5efee0,0x5efee1)]
print(' ',seq)
chk('N1a 0x5efed5 is ret and 0x5efed6 is pop esi (B report miscalled it a ret)',
    c.at(0x5efed5)[2]=='ret' and c.at(0x5efed6)[2]=='pop' and c.at(0x5efed6)[3]=='esi')
chk('N1b the failure stub reaches its own ret at 0x5efee0', c.at(0x5efee0)[2]=='ret')
chk('N1c stub entry 0x5efed6 has an inbound jcc from inside the body (0x5ef50c je)',
    c.at(0x5ef50c)[2]=='je' and c.at(0x5ef50c)[3]=='0x5efed6')
chk('N1d tab-aware body of 0x5ef4e0 is 712 insns ending at 0x5efee0',
    len(L.fbody_tbl(c,0x5ef4e0,S))==712
    and L.fbody_tbl(c,0x5ef4e0,S)[-1][0]==0x5efee0)
lin=win(0x5ef4e0,0x5efed5)
chk('N1e linear span 0x5ef4e0..0x5efed5 is 707 (B count correct for that span)',
    len(lin)==707, '%d'%len(lin))
chk('N1f 0x5efee1 is lea ecx,[ecx+0] (padding) and 0x5ef5dd indexes the table at 0x5efee4',
    c.at(0x5efee1)[2] in ('nop','lea')
    and c.at(0x5ef5dd)[3]=='dword ptr [eax*4 + 0x5efee4]')

print()
print('== N2 audit is right: cmp [0xa8b238] with an immediate is 130, not 181 ==')
imm=[1 for a,bs,mn,op in c.ins if mn=='cmp' and op.startswith('dword ptr [0xa8b238],')
     and re.match(r'^\d+$',op.split(',',1)[1].strip())]
reg=[op for a,bs,mn,op in c.ins if mn=='cmp' and op.startswith('dword ptr [0xa8b238],')
     and not re.match(r'^\d+$',op.split(',',1)[1].strip())]
chk('N2a immediate-form cmp count == 130', len(imm)==130, '%d'%len(imm))
chk('N2b register-form cmp count == 50', len(reg)==50, '%d'%len(reg))
chk('N2c total cmp on 0xa8b238 == 180; the 181st match was [ecx+0xa8b238] (different addressing)',
    len(imm)+len(reg)==180
    and any(op=='dword ptr [ecx + 0xa8b238], eax' for a,bs,mn,op in c.ins if mn=='cmp'))

print()
print('== N3 audit is right: B4 reasoning was wrong but the values are right ==')
for a,v in ((0x5ef720,'esi'),(0x5ef842,'esi'),(0x5ef85a,'edi'),(0x5efdab,'esi'),(0x5efde3,'edi')):
    print('  %x -> %s'%(a,c.at(a)[3]))
chk('N3a five sites carry exactly the register B named',
    all(c.at(a)[3]=='dword ptr [0xa8b238], %s'%v
        for a,v in ((0x5ef720,'esi'),(0x5ef842,'esi'),(0x5ef85a,'edi'),(0x5efdab,'esi'),(0x5efde3,'edi'))))
# B's conclusion for 0x5ef85a (edi==0) holds ON THE PATH, but B's stated reason
# ("no mov/xor edi between 0x5ef597 and 0x5ef85a") is false -- there are three.
def w2(s0,e0):
    lo=bisect.bisect_left(c.i2a,s0); hi=bisect.bisect_right(c.i2a,e0); return c.ins[lo:hi]
edi_defs=[('%x'%a,'%s %s'%(mn,op)) for a,bs,mn,op in w2(0x5ef4e0,0x5ef85a)
          if mn in ('mov','xor') and op.startswith('edi,')]
print('  edi defs in [0x5ef4e0,0x5ef85a]:',edi_defs)
chk('N3b audit correction CONFIRMED: B said no edi defs between 0x5ef597 and 0x5ef85a, but there are 5',
    len(edi_defs)==5, str(edi_defs))
edi_path=[('%x'%a,'%s %s'%(mn,op)) for a,bs,mn,op in w2(0x5ef7b0,0x5ef85a)
          if mn in ('mov','xor') and op.startswith('edi,')]
chk('N3c but the conclusion survives: on branch C (0x5ef7b0..0x5ef85a) edi is never redefined, so it still holds the 0 from 0x5ef597/0x5ef5ab',
    edi_path==[], str(edi_path))
chk('N3d the last edi def before branch C entry is a xor (0x5ef5ab), i.e. 0',
    [x for x in w2(0x5ef4e0,0x5ef5dd) if x[2]=='xor' and x[3]=='edi, edi'][-1][0]==0x5ef5ab)

print()
print('== N4 audit is right: 0x43e174 belongs to a different object (host 0x43e000) ==')
b=L.fbody_tbl(c,0x43e000,S)
near=sorted({int(m.group(1),16) for a,bs,mn,op in b for m in re.finditer(r'\+ (0x[0-9a-f]+)\]',op)
             if 0x3e0<=int(m.group(1),16)<=0x420})
print('  0x43e000 nearby offsets:',[hex(x) for x in near])
chk('N4a host 0x43e000 has no refs to +0x108/+0x188/+0x18c/+0x294 (not the LoadOptions layout)',
    not any(any('+ 0x%x]'%v in op for a,bs,mn,op in b) for v in (0x108,0x188,0x18c,0x294)))
chk('N4b 0x43e174 reads [ebp+0x3f0] but the host also touches +0x40c/+0x410 (beyond the 0x3f0 boundary)',
    any('+ 0x40c]' in op for a,bs,mn,op in b) and any('+ 0x410]' in op for a,bs,mn,op in b))
chk('N4c so B6 only supports "0 is used as absent" generally, not the LoadOptions class identity',
    c.at(0x43e174)[3]=='eax, dword ptr [ebp + 0x3f0]')

print('\nTOTAL PASS=%d FAIL=%d'%(P,F))
