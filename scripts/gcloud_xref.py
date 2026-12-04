import pefile, struct, numpy as np
p=r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloud.dll"
pe=pefile.PE(p,fast_load=True); b=open(p,'rb').read(); base=pe.OPTIONAL_HEADER.ImageBase
t=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text'); raw=b[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData]; ta=base+t.VirtualAddress
arr=np.frombuffer(raw,dtype=np.uint8)
targets=[0x180cd6428,0x180cd6648,0x180cd60ac,0x180cd6350]
for target in targets:
    hits=[]
    # lea rip-relative 48/4c 8d modrm mod00 rm101
    for i in range(len(raw)-7):
        if (raw[i]==0x48 or raw[i]==0x4c) and raw[i+1]==0x8d and (raw[i+2]&0xC7)==0x05:
            disp=struct.unpack_from('<i',raw,i+3)[0]
            if abs(ta+i+7+disp-target)<0x40:
                hits.append(ta+i)
                if len(hits)>=20: break
    print("target",hex(target),"hits",[hex(x) for x in hits])
