import pefile, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
p=r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloud.dll"
pe=pefile.PE(p,fast_load=True); b=open(p,'rb').read(); base=pe.OPTIONAL_HEADER.ImageBase
t=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text')
def off(va): return t.PointerToRawData+(va-(base+t.VirtualAddress))
for start,end in [(0x18008f800,0x180090700),(0x180090700,0x180090b00)]:
    data=b[off(start):off(end)]
    md=Cs(CS_ARCH_X86,CS_MODE_64)
    print("\n=====",hex(start))
    for ins in md.disasm(data,start):
        print(hex(ins.address),ins.mnemonic,ins.op_str)
