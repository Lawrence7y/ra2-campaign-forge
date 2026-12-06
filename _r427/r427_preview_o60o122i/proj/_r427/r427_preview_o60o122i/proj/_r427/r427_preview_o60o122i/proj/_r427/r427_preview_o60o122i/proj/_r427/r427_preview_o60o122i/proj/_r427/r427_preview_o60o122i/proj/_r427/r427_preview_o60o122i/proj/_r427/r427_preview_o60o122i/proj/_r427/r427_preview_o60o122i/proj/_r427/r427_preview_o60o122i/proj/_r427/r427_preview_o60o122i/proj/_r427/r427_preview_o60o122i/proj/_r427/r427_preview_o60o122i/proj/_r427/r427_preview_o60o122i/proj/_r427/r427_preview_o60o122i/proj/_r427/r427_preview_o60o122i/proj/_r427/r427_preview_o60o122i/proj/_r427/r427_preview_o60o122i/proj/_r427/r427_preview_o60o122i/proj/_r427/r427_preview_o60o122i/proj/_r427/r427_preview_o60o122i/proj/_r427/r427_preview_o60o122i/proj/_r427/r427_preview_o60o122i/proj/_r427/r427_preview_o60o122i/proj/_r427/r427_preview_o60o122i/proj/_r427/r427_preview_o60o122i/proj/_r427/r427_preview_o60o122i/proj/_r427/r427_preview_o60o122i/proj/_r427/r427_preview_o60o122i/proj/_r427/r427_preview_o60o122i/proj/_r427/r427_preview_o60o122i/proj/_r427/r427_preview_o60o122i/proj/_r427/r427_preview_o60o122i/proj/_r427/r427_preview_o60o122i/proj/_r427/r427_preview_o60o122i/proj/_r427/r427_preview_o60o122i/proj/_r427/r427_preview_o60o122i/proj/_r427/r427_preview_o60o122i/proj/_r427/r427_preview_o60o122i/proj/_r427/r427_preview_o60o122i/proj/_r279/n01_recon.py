# R279 main-session recon: classify 0x6d04f0 (four ret-4 branches) + callee identity recon
import n_util as U
TEXT_VA, TEXT_VS = 0x401000, 0x3df38d
RD_VA, RD_VS = U.SECS[1][1], U.SECS[1][2]
DT_VA, DT_VS = U.SECS[2][1], U.SECS[2][2]

def find_dw(imm, lo, hi):
    out=[]
    nm,va0,vs,raw,rawsz=U.sec_of(lo)
    hi=min(hi, va0+rawsz)
    t=U.rd(lo, hi-lo)
    for i in range(0, len(t)-3, 4):
        if int.from_bytes(t[i:i+4],'little')==imm: out.append(lo+i)
    return out

print("== 1. dword 0x6d04f0 site scan (.rdata 4-aligned, .text any-aligned) ==")
print(" .rdata4:", [hex(x) for x in find_dw(0x6d04f0, RD_VA, RD_VA+RD_VS)])
txt=U.rd(TEXT_VA, TEXT_VS)
hits=[]
pat=(0x6d04f0).to_bytes(4,'little')
i=txt.find(pat)
while i>=0:
    hits.append(TEXT_VA+i); i=txt.find(pat,i+1)
print(" .text any:", [hex(x) for x in hits])
print(" .data4:", [hex(x) for x in find_dw(0x6d04f0, DT_VA, DT_VA+DT_VS)])

print("\n== 2. which vtable slot holds 0x6d04f0 (walk back to COL) ==")
for site in find_dw(0x6d04f0, RD_VA, RD_VA+RD_VS):
    vt = site-4  # assume site is slot k of table starting at vt? compute base by scanning back
    # find enclosing table: scan back while dwords are in .text or known stop
    b=site
    while True:
        v=U.u32(b-4)
        if v is not None and (0x401000<=v<0x7ef38d):
            b-=4
        else: break
    col=U.u32(b-4)
    print(f" site={site:#x} table_base_guess={b:#x} slot={(site-b)//4} prev_dw={col:#x}" if col else f" site={site:#x} base={b:#x} slot={(site-b)//4} prev=None")

print("\n== 3. callee prologues ==")
for f in (0x6a7d70, 0x724730, 0x724580, 0x6d1200):
    ins=U.txt(f, 60)
    print(f" -- {f:#x}: {len(ins)} ins")
    for a,b,m,o in ins[:14]: print("   ", hex(a), b, m, o)

print("\n== 4. callers of 0x6d04f0 in .text (E8 rel32) ==")
cal=[]
for i in range(0, len(txt)-4):
    if txt[i]==0xE8:
        rel=int.from_bytes(txt[i+1:i+5],'little',signed=True)
        tgt=TEXT_VA+i+5+rel
        if tgt==0x6d04f0: cal.append(TEXT_VA+i)
print(" E8 callers:", [hex(x) for x in cal])
