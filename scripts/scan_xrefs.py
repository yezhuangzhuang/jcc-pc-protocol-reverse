import pefile, struct
p=r"D:\Program Files\jkchess\Game\x64\package\GameAssembly.dll"
pe=pefile.PE(p, fast_load=True)
target=0x18945b31c
data=open(p,'rb').read()
for secname in [b'.text', b'.il2cpp']:
    sec=next((s for s in pe.sections if s.Name.rstrip(b'\x00')==secname),None)
    if not sec: continue
    start=sec.PointerToRawData; end=start+sec.SizeOfRawData
    b=data[start:end]; base=pe.OPTIONAL_HEADER.ImageBase+sec.VirtualAddress
    print(secname,"size",len(b),"base",hex(base),flush=True)
    hits=[]
    # RIP-relative lea: 48/4c 8d modrm with mod=00 rm=101 (rip)
    for i in range(len(b)-7):
        if b[i] in (0x48,0x4c) and b[i+1]==0x8d:
            modrm=b[i+2]
            if modrm & 0xC7 == 0x05:
                disp=struct.unpack_from('<i',b,i+3)[0]
                va=base+i
                tgt=va+7+disp
                if abs(tgt-target)<0x100:
                    hits.append((va,tgt))
                    if len(hits)>=20: break
    # movabs imm64: 48 b8+reg
    for i in range(len(b)-10):
        if b[i]==0x48 and b[i+1] in (0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf):
            imm=struct.unpack_from('<Q',b,i+2)[0]
            if abs(imm-target)<0x100:
                hits.append((base+i,imm))
                if len(hits)>=40: break
    print("hits",[(hex(a),hex(t)) for a,t in hits[:40]],flush=True)
