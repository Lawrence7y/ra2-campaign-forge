import pickle,pefile,struct,re,json,bisect
from collections import Counter,defaultdict
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
slots=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/slots.json'))
S=set(slots['alls'])
print("== mnemonic histogram of all textual refs to 1008 slots ==")
mn=Counter(); forms=Counter(); rmv=[]
pat=re.compile(r'0x([0-9a-f]{5,8})')
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if '0x' not in ts: continue
    m0=ts.split(None,1)[0]
    addrs=[int(x.group(1),16) for x in pat.finditer(ts)]
    if not any(a in S for a in addrs): continue
    mn[m0]+=1
    if m0 not in ('fld','fsub','fmul','fdiv','fstp','fst','fild','fistp','fist','fadd','fsubr','fdivr','fcomp','fcom','mov','cmp','add','fcompp','fisttp','ftst'):
        forms[ts]+=1
    if m0 in ('add','sub','and','or','xor','inc','dec','xchg','adc','sbb','neg','not','sar','shl','shr'):
        if re.search(r'(add|sub|and|or|xor|inc|dec|xchg)\s+(DWORD|QWORD|WORD|BYTE) PTR ds:0x|^\s*(add|sub|and|or|xor|inc|dec)\s+ds:0x',ts):
            rmv.append(('%08x'%v,ts))
print("mnem:",dict(mn))
print("RMW candidates:",len(rmv),rmv[:8])
print("nonstandard forms:",len(forms))
for f in list(forms)[:15]: print("   ",f)
print("== textual refs using non-'ds:' absolute form for slot range ==")
c=0
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if 'ds:0x' in ts: continue
    if re.search(r'\[0x[0-9a-f]{8}\]',ts) or re.search(r'\b(0x87e[0-9a-f]{3}|0xb7[0-9a-f]{4})\b',ts):
        c+=1
        if c<=10: print("  ",('%08x'%v),ts)
print("count:",c)
print("== lea/immediate address-taken of slots ==")
taken=[]
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    m=ts.split(None,1)[0]
    if m in ('lea','push','mov','cmp','call','jmp') and any(int(x.group(1),16) in S for x in pat.finditer(ts)):
        # exclude actual data refs handled above: keep only if operand is a bare immediate/reg form (no ds:/[)
        if 'ds:0x' not in ts and 'PTR' not in ts:
            taken.append(('%08x'%v,ts))
print("address-taken/immediate:",len(taken),taken[:10])
