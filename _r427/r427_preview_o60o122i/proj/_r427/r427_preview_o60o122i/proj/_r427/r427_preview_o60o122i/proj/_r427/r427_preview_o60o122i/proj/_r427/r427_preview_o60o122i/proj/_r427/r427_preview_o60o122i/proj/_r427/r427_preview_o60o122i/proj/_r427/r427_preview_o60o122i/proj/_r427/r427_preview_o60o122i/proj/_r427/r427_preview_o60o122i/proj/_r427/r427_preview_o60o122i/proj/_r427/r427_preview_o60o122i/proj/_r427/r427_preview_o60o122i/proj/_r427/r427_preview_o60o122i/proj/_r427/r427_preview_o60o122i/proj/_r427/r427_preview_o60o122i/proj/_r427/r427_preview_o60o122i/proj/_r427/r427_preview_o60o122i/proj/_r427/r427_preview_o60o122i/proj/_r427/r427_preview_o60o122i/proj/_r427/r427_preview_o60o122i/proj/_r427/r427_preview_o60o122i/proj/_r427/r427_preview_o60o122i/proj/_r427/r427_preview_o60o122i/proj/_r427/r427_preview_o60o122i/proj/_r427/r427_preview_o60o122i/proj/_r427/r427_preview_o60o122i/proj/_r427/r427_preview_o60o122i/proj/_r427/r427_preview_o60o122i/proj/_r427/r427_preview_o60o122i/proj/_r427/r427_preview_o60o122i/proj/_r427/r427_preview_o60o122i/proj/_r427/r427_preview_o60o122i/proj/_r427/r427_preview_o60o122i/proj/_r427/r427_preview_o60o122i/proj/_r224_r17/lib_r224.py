import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import pefile
_PE = pefile.PE(L.PATH, fast_load=True)
_PE.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IAT = {}
for e in _PE.DIRECTORY_ENTRY_IMPORT:
    for i in e.imports:
        IAT[i.address] = (e.dll.decode() if isinstance(e.dll, bytes) else e.dll,
                          i.name.decode() if i.name else 'ord%d' % i.ordinal)
def iat(slot):
    return IAT.get(slot)
