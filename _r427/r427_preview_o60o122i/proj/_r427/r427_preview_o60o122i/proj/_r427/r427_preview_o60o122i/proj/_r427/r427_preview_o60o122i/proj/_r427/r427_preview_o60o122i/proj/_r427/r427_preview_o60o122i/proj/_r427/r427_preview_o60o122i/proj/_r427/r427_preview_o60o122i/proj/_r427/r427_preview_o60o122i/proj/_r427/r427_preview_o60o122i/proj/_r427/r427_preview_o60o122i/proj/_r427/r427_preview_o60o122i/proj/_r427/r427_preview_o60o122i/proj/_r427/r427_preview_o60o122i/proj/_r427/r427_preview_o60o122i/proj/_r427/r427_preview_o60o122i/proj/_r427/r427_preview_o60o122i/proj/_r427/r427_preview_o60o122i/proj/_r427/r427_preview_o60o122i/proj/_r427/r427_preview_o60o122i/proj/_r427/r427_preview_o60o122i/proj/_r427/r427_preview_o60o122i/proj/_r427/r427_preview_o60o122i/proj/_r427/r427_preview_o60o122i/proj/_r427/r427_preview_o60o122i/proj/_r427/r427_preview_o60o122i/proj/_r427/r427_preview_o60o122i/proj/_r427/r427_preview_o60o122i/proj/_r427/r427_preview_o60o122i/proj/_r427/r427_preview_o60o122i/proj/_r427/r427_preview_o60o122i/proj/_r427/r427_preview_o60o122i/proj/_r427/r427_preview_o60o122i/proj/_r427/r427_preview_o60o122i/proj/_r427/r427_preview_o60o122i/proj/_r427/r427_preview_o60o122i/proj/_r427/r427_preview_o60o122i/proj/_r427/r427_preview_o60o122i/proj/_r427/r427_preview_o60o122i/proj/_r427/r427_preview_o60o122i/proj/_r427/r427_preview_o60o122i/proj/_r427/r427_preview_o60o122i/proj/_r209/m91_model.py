# R209 m91: rebuild corrected with exact x86 16-bit sar semantics and correct table scales.
import sys, os, math, struct, json, hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
os.chdir(ROOT)
sys.path.insert(0,'_r185')
import pe185 as P
RAW=P.RAW; SHA=hashlib.sha256(RAW).hexdigest()
def u32(va): return struct.unpack('<I',RAW[P.r2o(va):P.r2o(va)+4])[0]
def f32(va): return struct.unpack('<f',RAW[P.r2o(va):P.r2o(va)+4])[0]
def f32b(b): return struct.unpack('<f',b)[0]
K_ONE_D=1.0; K_ZERO_D=0.0; K_PI2_D=1.5707963267948966; K_NEG1_D=-1.0
K_651=651.89864690440334
K_INV2048=0.19579646224156022  # dword at 0x7e8978, as double (this is 401/2048)
K_PI4096=0.00076699039394282058
K_INV2048B=0.00048828125
K_PI2048=0.0015339807878856412
K_ONE_F=f32(0x7e2ac8); K_2607=f32(0x8223b0)
SIN_BASE=0x84f084; ASIN_BASE=0x859094; TAN_BASE=0x85d0a4; SQRT_BASE=0x8650bc; TAN2_BASE=0x8610a4
SIN_TAB=[f32b(RAW[P.r2o(SIN_BASE)+4*i:P.r2o(SIN_BASE)+4*i+4]) for i in range(10241)]
ASIN_TAB=[f32b(RAW[P.r2o(ASIN_BASE)+4*i:P.r2o(ASIN_BASE)+4*i+4]) for i in range(4097)]
TAN_TAB=[f32b(RAW[P.r2o(TAN_BASE)+4*i:P.r2o(TAN_BASE)+4*i+4]) for i in range(4096)]
TAN2_TAB=[f32b(RAW[P.r2o(TAN2_BASE)+4*i:P.r2o(TAN2_BASE)+4*i+4]) for i in range(4096)]
SQRT_TAB=[u32(SQRT_BASE+4*i) for i in range(16384)]
# Effective post-rebuild table images (rebuilders write mirrored data into BSS padding):
# sin table 0x84f084..0x859087 has 10241 entries; cos uses base 0x84f088;
# tan table 0x85d0a4..0x8610a7 has 4096 entries; negative half at 0x8610a4 = mirror.
# We model negative-side reads by sign-mirroring the canonical table values.
def tbl(tab,i): return tab[i] if 0<=i<len(tab) else 0.0
def ftol(x): return int(x) if x>=0 else -int(-x)
def fround(x): return int(math.floor(x+0.5)) if x>=0 else -int(math.floor(-x+0.5))
def i32(x):
    x&=0xffffffff
    return x-0x100000000 if x>=0x80000000 else x
def rndf(x): return struct.unpack('<f',struct.pack('<f',x))[0]

# --- exact x86 folding: cdq; sub eax,edx; sar eax,1; and eax,0x80001fff;
# dec/jns etc; this sar is on full eax (32-bit), NOT ax.  Verified by disasm. ---
def fold_sin_idx(n, mask=0x80001fff, neg_add=0x2000, odd_cmp=0x1fff):
    # cdq; sub eax,edx; sar eax,1; and eax,0x80001fff
    cl=n&1
    edx=0xffffffff if n<0 else 0
    eax=i32(n)-edx            # for n>=0: n; for n<0: n+1
    eax=i32(eax)>>1           # arithmetic shift => for n<0: -(|n|-1)/2 = -(n-1)/2
    eax&=0x80001fff           # keep sign bit + low 13 bits
    sa=i32(eax)
    if sa<0:
        # dec; or 0xffffe000; inc; jns +0x2000 -- equivalent to sign-extending low13
        sa=(sa-1)|0xffffe000
        sa=i32(sa+1)
        if sa>=0: sa+=neg_add
    eax=sa&0xffffffff
    if cl and eax<odd_cmp: eax+=1
    return eax

def fold_tan_idx(n):
    e=n&0x80000fff
    if e<0:
        e-=1; e|=0xfffff000; e+=1; e=i32(e)
        if e>=0: e+=0x1000
    return e&0xffffffff

def sqrt_from_bits(bits, conv=ftol, tab=SQRT_TAB):
    if bits==0: return 0.0
    ecx=bits&0x7fffff
    eax=(bits>>0x17)-0x7f
    if eax&1: ecx|=0x800000
    # sar ax,1 and movsx eax,ax: 16-bit signed
    a16=eax&0xffff
    if a16&0x8000: a16-=0x10000
    a16=(a16>>1)&0xffff
    if a16&0x8000: a16-=0x10000
    idx=ecx>>0xa
    val=tab[idx] if 0<=idx<len(tab) else 0
    bits2=(val+((a16+0x7f)<<0x17))&0xffffffff
    return struct.unpack('<f',struct.pack('<I',bits2))[0]

def sqrt_model(x,conv=ftol,tab=SQRT_TAB):
    ax=-x if x<0 else x
    if ax==0: return 0.0
    bits=struct.unpack('<I',struct.pack('<f',rndf(ax)))[0]
    return sqrt_from_bits(bits,conv,tab)

# ============ 15 model functions ============
def f_4cac40(x,conv=ftol,tab=SQRT_TAB):
    if x!=x: return 0.0
    return sqrt_model(x,conv,tab)

def f_4cacb0(x,conv=ftol,tab=SIN_TAB,k=K_2607):
    n=conv(x*k)
    idx=fold_sin_idx(n)
    u=idx&0x1fff
    v=tbl(tab,u)
    return -v if idx&0x80000000 else v

def f_4cad00(x,conv=ftol,tab=SIN_TAB,k=K_2607):
    n=conv(x*k)
    # same fold but neg_add=0x2800, positive add=0x800, odd_cmp=0x27ff
    cl=n&1; edx=0xffffffff if n<0 else 0
    eax=i32(n)-edx; eax=i32(eax)>>1
    eax&=0x80001fff
    sa=i32(eax)
    if sa<0:
        sa-=1; sa|=0xffffe000; sa+=1; sa=i32(sa)
        if sa>=0: sa+=0x2800
    else: sa+=0x800
    idx=sa&0xffffffff
    if cl and idx<0x27ff: idx+=1
    return tbl(tab,idx&0x1fff)

def f_4cad50(x,conv=ftol,tab=TAN_TAB,k=K_651):
    n=conv(x*k)
    e=fold_tan_idx(n)
    return tbl(tab,e&0xffffffff)

def f_4cad80(x,conv=ftol,tab=ASIN_TAB,k=-2048.0,one=K_ONE_F):
    n=conv((x+one)*k)
    # ecx = 0x859094 - 4*n; dword constant at 0x7e8978 = -2048.0f
    return tbl(tab,-n)

def f_4cadb0(x,conv=ftol,tab=ASIN_TAB,k=-2048.0,one=K_ONE_F,pi2=K_PI2_D):
    n=conv((x+one)*k)
    return pi2-tbl(tab,-n)

def f_4cb060(x,conv=ftol,tab=SQRT_TAB):
    if x!=x: return 0.0
    return sqrt_model(x,conv,tab)

def f_4cb1a0(x,conv=ftol,tab=SIN_TAB,k=K_2607):
    # cos via half-step table base 0x84f088 = SIN_TAB index+1
    n=conv(x*k)
    cl=n&1; edx=0xffffffff if n<0 else 0
    eax=i32(n)-edx; eax=i32(eax)>>1; eax&=0x80001fff
    sa=i32(eax)
    if sa<0:
        sa-=1; sa|=0xffffe000; sa+=1; sa=i32(sa)
        if sa>=0: sa+=0x2800
    else: sa+=0x800
    idx=sa&0xffffffff
    if cl and idx<0x27ff: idx+=1
    return tbl(tab,(idx+1)&0x1fff)

def f_4cb260(x,conv=ftol,tab=ASIN_TAB,k=-2048.0,one=K_ONE_F):
    return f_4cad80(x,conv,tab,k,one)

def f_4cb290(x,conv=ftol,tab=ASIN_TAB,k=-2048.0,one=K_ONE_F,pi2=K_PI2_D):
    return f_4cadb0(x,conv,tab,k,one,pi2)

def f_4cb320(x,conv=ftol,tab=TAN_TAB,tab2=TAN2_TAB,k=K_651):
    n=conv(x*k)
    e=n&0x80000fff
    return tbl(tab if x>=0 else tab2,e&0xffffffff)

# --- rebuilders ---
def f_4caf20_rebuild(conv=ftol,tab=SQRT_TAB):
    out=[]
    for i in range(8192):
        bits=((i|0xfe000)<<0xa)&0xffffffff
        v=sqrt_from_bits(bits,conv,tab)
        vb=struct.unpack('<I',struct.pack('<f',rndf(v)))[0]
        out.append(vb&0x7fffff)
    return out

def f_4cb0e0_rebuild(conv=ftol,tab=SIN_TAB):
    out=[]
    for i in range(10241):
        n=conv((i*K_PI4096)*K_2607)
        idx=fold_sin_idx(n)
        u=idx&0x1fff
        v=tbl(tab,u)
        out.append(-v if idx&0x80000000 else v)
    return out

def f_4cb200_rebuild(conv=ftol,tab=ASIN_TAB):
    out=[]
    for i in range(4097):
        v=i*K_INV2048B-K_ONE_D
        n=conv((v+K_ONE_D)*(-2048.0))
        out.append(tbl(tab,-n))
    return out

def f_4cb2c0_rebuild(conv=ftol,tab=TAN_TAB):
    out=[]
    for i in range(4096):
        n=conv(i*K_PI2048*K_651)
        out.append(tbl(tab,fold_tan_idx(n)))
    return out

