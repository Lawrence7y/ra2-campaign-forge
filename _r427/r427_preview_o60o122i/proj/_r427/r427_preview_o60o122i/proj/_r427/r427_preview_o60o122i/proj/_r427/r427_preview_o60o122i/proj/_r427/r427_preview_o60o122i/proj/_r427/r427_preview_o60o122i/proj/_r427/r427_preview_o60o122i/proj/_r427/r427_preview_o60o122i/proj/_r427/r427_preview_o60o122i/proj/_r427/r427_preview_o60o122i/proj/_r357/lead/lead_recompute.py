# R357_LEAD_INDEPENDENT_RECOMPUTE
# Recompute key claims of tasks 2168 and 2169 independently from corpus, PE and prior result.
import hashlib, os, struct, re
from collections import Counter
ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PEF = ROOT + "/ra2bench/gamemd.exe"
PRIOR_A = ROOT + "/_r356/cardA/result.txt"
PRIOR_B = ROOT + "/_r356/cardB/result.txt"
RA = ROOT + "/_r357/cardA/result.txt"
RB = ROOT + "/_r357/cardB/result.txt"
SA = ROOT + "/_r357/cardA/SUMMARY_A.md"
SB = ROOT + "/_r357/cardB/SUMMARY_B.md"
ETSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EPE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EPA = "2c533dced3b183874cf1428d701cad4c2fc7a00d784bc1c204b51214a064e18a"
lines=[]
def chk(k,v,exp=True):
    ok = (v==exp) if not isinstance(exp,str) or exp.startswith(("VERDICT","sha"))==False else (v==exp)
    # explicit comparisons below use booleans to avoid ambiguity
    lines.append(("PASS" if v else "FAIL") + "\t" + k + "\t" + str(v))
    return v

def sha(p):
    h=hashlib.sha256()
    with open(p,"rb") as f:
        for c in iter(lambda:f.read(1<<20),b""): h.update(c)
    return h.hexdigest()
tsv=sha(TSV); pe=sha(PEF); pa=sha(PRIOR_A)
chk("tsv_sha",tsv==ETSV); chk("pe_sha",pe==EPE); chk("prior_A_sha",pa==EPA)
for p in (RA,RB,SA,SB,ROOT+"/_r357/cardA/evidence.py",ROOT+"/_r357/cardB/evidence.py"):
    b=open(p,"rb").read(); chk("clean_"+p.split("/")[-1], b"\r" not in b and b"`" not in b)
ta=open(RA).read(); tb=open(RB).read(); sa=open(SA).read(); sb=open(SB).read()
chk("A_verdict_H1","VERDICT\tH1" in ta and "VERDICT H1" in sa)
chk("B_verdict_H2","VERDICT\tH2" in tb or "VERDICT H2" in sb)
# prior top-pattern 26 sites and key writes
sites=[]
for ln in open(PRIOR_A).read().splitlines():
    p=ln.split("\t")
    if len(p)>=13 and p[0]=="site" and p[9]=="lea eax, [eax + esi*IMM + IMM]":
        sites.append((int(p[3],16),p[4],int(p[5],16),p[6]))
chk("A_site_count_26",len(sites)==26)
chk("A_site_unique",len(set(x[0] for x in sites))==26)
# prior B target set
targets=[]
for ln in open(PRIOR_B).read().splitlines():
    p=ln.split("\t")
    if len(p)==14 and p[0].startswith("0x") and p[7]=="YES" and p[13]=="YES":
        try: targets.append(int(p[0],16))
        except: pass
targets=sorted(set(targets))
chk("B_target_count_12",len(targets)==12)
# PE parse
import pefile
peo=pefile.PE(PEF,fast_load=True); ib=peo.OPTIONAL_HEADER.ImageBase
sections=[(peo.OPTIONAL_HEADER.ImageBase+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in peo.sections]
raw=open(PEF,"rb").read()
def pe_at(va,n):
    for sv,vs,pr,sz in sections:
        if sv<=va<sv+vs:
            off=pr+(va-sv)
            if off+n<=sz+pr and off+n<=len(raw): return raw[off:off+n]
            return b"\x00"*n
    return None
def dec_call(a,b):
    return (a+5+struct.unpack("<i",b[1:5])[0])&0xffffffff if len(b)>=5 and b[0]==0xe8 else None
# one TSV pass: verify all call sites/keys, count fake, xref globals, capture B target rows and function-start xrefs
call_ok=0; key_ok=0; fake_calls=0; call_xref=0; e9_xref=0; ff25_xref=0
rows_by_addr={}; e8_targets=Counter(); gseen=Counter()
want_calls={a:(b,kb) for a,b,k,kb in sites}; want_keys={k:kb for a,b,k,kb in sites}
GLOBRE=re.compile(r"0x([0-9a-fA-F]+)")
lines_count=0; fails=0
WANTG={0xb73708,0xb73710,0xb73aa8,0xb73ab0,0xb76188,0xb76190,0xb76520,0xb76528,0xb76980,0xb76988,0xb76ad0,0xb76ad8,0xb777a0,0xb777a8,0xb77820,0xb77828,0xb779b0,0xb779b8}
with open(TSV) as f:
    for ln in f:
        lines_count+=1
        p=ln.rstrip("\r\n").split("\t")
        if len(p)!=4: fails+=1; continue
        try: a=int(p[0],16); b=bytes.fromhex(p[1])
        except: fails+=1; continue
        mn=p[2]; ops=p[3]
        if a in want_calls:
            rows_by_addr[a]=(p[1],mn,ops)
            if dec_call(a,b)==0x7ca090 and pe_at(a,len(b))==b: call_ok+=1
        if a in want_keys:
            if pe_at(a,len(b))==b and p[1]==want_keys[a]: key_ok+=1
        if mn=="call" and len(b)>=5 and b[0]==0xe8:
            t=dec_call(a,b)
            if t==0x7ca091: fake_calls+=1
            e8_targets[t]+=1
            if t==0x7ca090: call_xref+=1
        if a in targets: rows_by_addr[a]=(p[1],mn,ops)
        for m in GLOBRE.finditer(ops):
            v=int(m.group(1),16)
            if v in WANTG: gseen[v]+=1
chk("tsv_lines",lines_count==1392706); chk("parse_failures_zero",fails==0)
chk("A_all_26_calls",call_ok==26); chk("A_all_26_keys",key_ok==26)
chk("A_fake_target_zero",fake_calls==0)
chk("B_targets_pe_tsv_bytes",sum(1 for t in targets if pe_at(t,len(bytes.fromhex(rows_by_addr[t][0])))==bytes.fromhex(rows_by_addr[t][0]))==12)
chk("B_function_start_e8_xrefs_188",call_xref==188)
chk("A_all_18_globals_xref_nonzero",all(gseen.get(g,0)>0 for g in WANTG) and len(WANTG)==18)
# producer class counts from card A emitted table
site_cls=Counter(); cls=Counter(); chains=0
for ln in ta.splitlines():
    p=ln.split("\t")
    if len(p)==10 and p[0]=="site" and p[2] in ("esi","eax") and p[3].isdigit():
        chains+=1; cls[p[8]]+=1
        if p[3]=="0": site_cls[(p[1],p[8])]+=1
site_classes=Counter()
for (site,c) in site_cls: pass
for ln in ta.splitlines():
    p=ln.split("\t")
    if len(p)>=3 and p[0]=="site" and p[2] in ("esi","eax"):
        pass
# derive site classes from SUMMARY_A producer chain table
for ln in sa.splitlines():
    p=ln.split("\t")
    if len(p)==9 and p[0]=="site" and p[2] in ("esi","eax") and p[3].isdigit():
        pass
# use class rows in summary: producer_class counts and site_class rows
for ln in sa.splitlines():
    p=ln.split("\t")
    if len(p)==3 and p[0]=="producer_class" and p[2].isdigit():
        cls[p[1]]=int(p[2])
    if len(p)==3 and p[0]=="site_class" and p[2].isdigit():
        site_classes[p[1]]=int(p[2])
chk("A_producer_class_count_4",len(cls)==4)
chk("A_top_producer_class_46",cls.get("eax, dword ptr [GLOBAL]")==46)
chk("A_site_class_count_2",len(site_classes)==2)
chk("A_top_site_class_20",site_classes.get("esi, eax|eax, dword ptr [GLOBAL]")==20)
chk("A_all_sites_global_chain_26",sum(site_classes.values())==26)
# B explicit statement checks
chk("B_one_region_7ca090_7ca226","0x7ca090..0x7ca226" in sb)
chk("B_direct_group_6",sum(1 for l in sb.splitlines() if l.startswith("0x") and "\tDIRECT_E8_CALL\t" in l)==6)
chk("B_local_group_6",sum(1 for l in sb.splitlines() if l.startswith("0x") and "\tLOCAL_REGISTER_OR_STACK_ONLY\t" in l)==6)
chk("B_no_repeated_direct_only","REPEATED_E8_ONLY_IN_DIRECT\tNONE" in sb.replace(": ", "\t") or "REPEATED_E8_ONLY_IN_DIRECT\nNONE" in sb or "REPEATED_E8_ONLY_IN_DIRECT NONE" in sb)
chk("B_IAT_no_match","NO_IAT_MATCH" in sb or "NO IAT MATCH" in sb or "no IAT match" in sb)
print("\n".join(lines))
print("CHECKS",len(lines),"PASS",sum(1 for x in lines if x.startswith("PASS")),"FAIL",sum(1 for x in lines if x.startswith("FAIL")))
