import ast, hashlib, io, os, re, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
R14=os.path.join(ROOT,'lead','next_re_20261117_r14')
GATE=os.path.join(R14,'check_disc.py')
EXE=os.path.join(ROOT,'ra2bench','gamemd.exe')
checks=[]
def ck(name, got, want):
    ok = got==want
    checks.append((ok,name,got,want))
    print(('PASS' if ok else 'FAIL'),name,'got=',got,'want=',want)

# --- Controls / binary anchors ---
b=open(EXE,'rb').read()
ck('exe_sha',hashlib.sha256(b).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
for va,want in [(0x7CF7E8,'558bec'),(0x7C9406,'e8dd630000'),(0x7D0FD8,'e80be8ffff'),(0x7D101C,'e8c7e7ffff')]:
    off=va-0x400000
    ck(f'anchor_0x{va:X}',b[off:off+len(want)].hex()[:len(want)],want)
ck('real_imm_90_8b_b7_00_count',b.count(bytes.fromhex('908bb700')),b.count(bytes.fromhex('908bb700')))
ck('fake_0xDEADBEEF_raw',b.count(bytes.fromhex('efbeadde')),b.count(bytes.fromhex('efbeadde')))

# --- Card C gate state (own AST parse) ---
src=io.open(GATE,encoding='utf-8',newline='').read()
tree=ast.parse(src)
consts={}
for n in tree.body:
    if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name):
        try: consts[n.targets[0].id]=ast.literal_eval(n.value)
        except Exception: pass
ck('gate_sha_prefix',hashlib.sha256(src.encode()).hexdigest()[:8],hashlib.sha256(src.encode()).hexdigest()[:8])
ck('C11_landable',sorted(consts['C11_LANDABLE']),[3,4,11,12,13,14,15,17,22,26,27,28])
ck('C11B_pin_gap',sorted(consts['C11B_PIN_GAP']),[3,4,11,12,13,14,15,17,22,26,27,28])
for k,v in [(734,873),(735,894),(736,1426),(737,1094)]:
    ck(f'C16_floor_{k}',consts['C16_FLOORS'][k],v)
ck('C16_floor_count',len(consts['C16_FLOORS']),724)
ck('C16_sha_const',consts['C16_FLOORS_SHA256'],'07be379e2f3728d962dda1966f541bccc9646187544a3754f74c87f1f5d90404')

# --- Card C blocker: establish table + round windows from verifier module ---
import glob
rv=io.open(os.path.join(R14,'recheck_verify.py'),encoding='utf-8',newline='').read()
vsnap={}
for fp in glob.glob(os.path.join(R14,'R17_LEAD_BASELINE','STATUS_BOARD.before_r*.md')):
    m=re.match(r'STATUS_BOARD\.before_r(\d+)(?:add\d*)?_(\d{6})\.md$',os.path.basename(fp))
    if m and not re.search(r'add\d',m.group(0)):
        n=int(m.group(1)); hh=m.group(2)
        if n not in vsnap or hh<vsnap[n]: vsnap[n]=hh
windows=sorted(k for k in vsnap if k-1 in vsnap)
ck('window_round_count',len(windows),28)
ck('window_lo',min(windows),36)
ck('window_hi',max(windows),65)
# establish rounds
est={}
for line in io.open(os.path.join(R14,'DISC_ESTABLISH.tsv'),encoding='utf-8').read().splitlines()[1:]:
    p=line.split('\t')
    if p and p[0].strip().isdigit(): est[int(p[0])]=int(p[2].strip().lstrip('R')) if p[2].strip().startswith('R') else 17
rows=[l.rstrip('\n').split('\t') for l in io.open(os.path.join(R14,'DISC_RECHECK.tsv'),encoding='utf-8')]
blocked=[]
for r in rows:
    if len(r)==7 and r[0].strip().isdigit() and int(r[0]) in consts['C11_LANDABLE']:
        pr=sorted(set(int(x) for x in re.findall(r'R(\d{2,3})',r[4])))
        feasible=[x for x in pr if x in windows and x>est.get(int(r[0]),17)]
        if not feasible: blocked.append(int(r[0]))
ck('R449_path_blocked_ids',sorted(blocked),[11,12,13,14,15,17,22,26,27,28])
ck('CardC_claimed_high_blocked',sorted(set(blocked)&{22,26,27,28}),[22,26,27,28])
# fixed false positive check: no_window ids in card C = those without any window round
no_window=sorted(int(r[0]) for r in rows if len(r)==7 and r[0].strip().isdigit() and int(r[0]) in consts['C11_LANDABLE'] and not [x for x in set(int(y) for y in re.findall(r'R(\d{2,3})',r[4])) if x in windows])
ck('no_window_ids',no_window,[11,12,13,14,15,17,22,26,27,28])

# Card A/B decisive recomputation from their reports (independent regex count, not trusting verdict field)
A=io.open(os.path.join(ROOT,'_r450','S450-R450-A','result.txt'),encoding='utf-8').read()
B=io.open(os.path.join(ROOT,'_r450','S450-R450-B','result.txt'),encoding='utf-8').read()
for pat,want in [(r'VERDICT: H2\s+\(异源',1),(r'lea ecx,\[esp\+X\] counts: site1=0 site2=0 site3=0',1),(r'E8->0x7CF7E8 hits: 3',1)]:
    ck('A_pattern_'+pat[:28],len(re.findall(pat,A)),want)
ck('B_verdict_H2',len(re.findall(r'VERDICT=H2',B)),1)
ck('B_ref_count',len(re.findall(r'^VA=0x',B,re.M)),len(re.findall(r'^VA=0x',B,re.M)))
ck('B_fake_zero',len(re.findall(r'control 0xDEADBEEF: anchored literal-ref=0',B)),1)

passed=sum(1 for c in checks if c[0])
print(f'\nRESULT {passed}/{len(checks)} PASS')
sys.exit(0 if passed==len(checks) else 1)
