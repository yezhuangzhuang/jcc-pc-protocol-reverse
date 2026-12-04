# -*- coding: utf-8 -*-
import pefile, re, sys
p=r"D:\Program Files\jkchess\Game\x64\package\GameAssembly.dll"
pe=pefile.PE(p, fast_load=True)
print("image base",hex(pe.OPTIONAL_HEADER.ImageBase))
for s in pe.sections:
    print(s.Name.rstrip(b'\x00').decode('latin1','ignore'), hex(s.VirtualAddress), hex(s.Misc_VirtualSize), hex(s.SizeOfRawData))
# find target string
needle=b'LQTCryptoUtil::Decrypt_Internal'
data=open(p,'rb').read()
idx=data.find(needle)
print("needle file offset",idx)
if idx>=0:
    # map file offset to VA
    va=None
    for s in pe.sections:
        start=s.PointerToRawData; end=start+s.SizeOfRawData
        if start<=idx<end:
            va=pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress+(idx-start)
            print("section",s.Name,"VA",hex(va))
            break
    # find all occurrences
    pos=0; occ=[]
    while True:
        i=data.find(needle,pos)
        if i<0: break
        occ.append(i); pos=i+1
    print("occurrences",len(occ),[hex(x) for x in occ[:10]])
# exports
try:
    exps=[e for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name]
    print("exports",len(exps))
    for e in exps:
        n=e.name.decode('latin1','ignore')
        if 'LQT' in n or 'Crypto' in n or 'lockstep' in n.lower():
            print(n,hex(e.address))
except Exception as e: print("no exports",e)
