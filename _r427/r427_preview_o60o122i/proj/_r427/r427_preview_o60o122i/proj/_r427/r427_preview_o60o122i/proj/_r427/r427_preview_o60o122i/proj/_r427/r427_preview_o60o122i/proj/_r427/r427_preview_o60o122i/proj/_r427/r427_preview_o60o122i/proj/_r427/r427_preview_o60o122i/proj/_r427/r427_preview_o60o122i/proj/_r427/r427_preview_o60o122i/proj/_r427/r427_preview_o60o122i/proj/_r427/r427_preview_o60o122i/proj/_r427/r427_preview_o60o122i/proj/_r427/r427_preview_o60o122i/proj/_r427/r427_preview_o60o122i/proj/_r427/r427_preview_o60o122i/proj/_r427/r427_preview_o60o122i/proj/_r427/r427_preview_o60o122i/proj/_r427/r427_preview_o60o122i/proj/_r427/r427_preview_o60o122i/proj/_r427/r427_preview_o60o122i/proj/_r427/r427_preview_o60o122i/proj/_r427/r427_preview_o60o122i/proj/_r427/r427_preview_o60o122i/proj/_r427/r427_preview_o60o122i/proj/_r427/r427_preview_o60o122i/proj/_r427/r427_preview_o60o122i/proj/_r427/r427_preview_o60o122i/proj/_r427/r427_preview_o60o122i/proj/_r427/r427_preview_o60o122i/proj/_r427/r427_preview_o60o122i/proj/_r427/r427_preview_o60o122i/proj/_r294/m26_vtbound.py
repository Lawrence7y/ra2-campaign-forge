import sys,re,struct,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
def dw(va):
    o=S.off(va)
    return struct.unpack_from('<I',S.data,o)[0] if o is not None else None
def colname(col):
    if not col: return None
    td=dw(col+12)
    return S.cstr(td+8) if td else None
VT=0x7ed2e4
print("vtable 0x%x slots:"%VT)
for k in range(10):
    a=VT+4*k
    print("   +0x%02x %x = %s"%(k*4,a,hex(dw(a))))
print("0x7ed308 = %x  -> COL? name=%r"%(dw(0x7ed308),colname(dw(0x7ed308))))
print("0x7ed30c vtable name=%r"%(colname(dw(0x7ed30c-4))))
chk("vtable 0x7ed2e4 has exactly 9 slots (0x7ed308 is a COL, not code)", colname(dw(0x7ed308)) is not None, str(colname(dw(0x7ed308))))
chk("next vtable after it is DynamicVectorClass", colname(dw(0x7ed30c-4))==".?AV?$DynamicVectorClass@PAVFileEntryClass@@@@", str(colname(dw(0x7ed30c-4))))
# immediate-use shapes
shapes=collections.Counter(); other=[]
for a,bs,mn,op in c.ins:
    if '0xa8b238' in op and '[' not in op:
        key=(mn, op.split(',')[0])
        shapes[key]+=1
        if not (mn=='mov' and op=='ecx, 0xa8b238'): other.append((a,mn,op))
print("immediate-use shapes:",dict(shapes))
print("non-mov-ecx immediate uses:",[(hex(a),mn,op) for a,mn,op in other])
chk("only 2 non-this immediate uses of BASE", len(other)==2, str(len(other)))
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
