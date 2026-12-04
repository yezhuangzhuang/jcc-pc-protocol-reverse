import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
p=r"D:\Program Files\jkchess\Game\x64\package\GameAssembly.dll"
pe=pefile.PE(p,fast_load=True)
sec=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'il2cpp')
data=open(p,'rb').read(); base=pe.OPTIONAL_HEADER.ImageBase+sec.VirtualAddress
for va in [0x188c69e01,0x188c69e51,0x188c69f30,0x188c6a020]:
    off=sec.PointerToRawData+(va-base)
    print("\nVA",hex(va),"off",hex(off))
    b=data[off-80:off+200]
    md=Cs(CS_ARCH_X86,CS_MODE_64)
    for ins in md.disasm(b,va-80):
        print(hex(ins.address),ins.mnemonic,ins.op_str)
