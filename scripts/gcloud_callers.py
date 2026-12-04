import pefile, struct
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
p=r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloud.dll"
pe=pefile.PE(p,fast_load=True); b=open(p,'rb').read(); base=pe.OPTIONAL_HEADER.ImageBase
t=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text'); raw=b[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData]; ta=base+t.VirtualAddress
targets=[0x180034bcc,0x18008f960,0x18008fc40,0x1800905b0,0x180090330]
for tgt in targets:
    hits=[]
    for i in range(len(raw)-5):
        if raw[i]==0xe8:
            rel=struct.unpack_from('<i',raw,i+1)[0]
            if ta+i+5+rel==tgt:
                hits.append(ta+i)
                if len(hits)>=20: break
    print("TARGET",hex(tgt),"callers",[hex(x) for x in hits])
    md=Cs(CS_ARCH_X86,CS_MODE_64)
    for va in hits[:3]:
        off=t.PointerToRawData+(va-ta)
        print("--caller",hex(va))
        data=b[off-80:off+120]
        for ins in md.disasm(data,va-80): print(hex(ins.address),ins.mnemonic,ins.op_str)
