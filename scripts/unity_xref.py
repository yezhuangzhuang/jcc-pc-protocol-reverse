import pefile, struct, numpy as np
p=r"D:\Program Files\jkchess\Game\x64\package\UnityPlayer.dll"
pe=pefile.PE(p,fast_load=True)
print("sections raw/va")
for s in pe.sections: print(s.Name.rstrip(b'\x00'),hex(s.PointerToRawData),hex(s.VirtualAddress),hex(s.SizeOfRawData))
needle=b'LQTCryptoUtil::Decrypt_Internal'
data=open(p,'rb').read(); idx=data.find(needle)
print("idx",idx)
for s in pe.sections:
    if s.PointerToRawData <= idx < s.PointerToRawData+s.SizeOfRawData:
        va=pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress+(idx-s.PointerToRawData)
        print("string VA",hex(va),"section",s.Name)
        break
# scan text for lea/movabs refs to string VA
target=va
sec=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text')
raw=data[sec.PointerToRawData:sec.PointerToRawData+sec.SizeOfRawData]
base=pe.OPTIONAL_HEADER.ImageBase+sec.VirtualAddress
b=np.frombuffer(raw,dtype=np.uint8)
print("text",len(b),hex(base))
# movabs
tb=struct.pack('<Q',target); pos=raw.find(tb); print('imm64',[(hex(base+x)) for x in [pos] if x>=0])
# lea
m=((b[:-7]==0x48)|(b[:-7]==0x4c))&(b[1:-6]==0x8d)&(((b[2:-5]&0xC7)==0x05))
idx2=np.nonzero(m)[0]; print("lea candidates",len(idx2))
hits=[]
for i in idx2:
    disp=int.from_bytes(raw[i+3:i+7],'little',signed=True)
    if abs(base+i+7+disp-target)<0x100:
        hits.append(base+i)
        if len(hits)>=20: break
print("hits",[hex(x) for x in hits])
