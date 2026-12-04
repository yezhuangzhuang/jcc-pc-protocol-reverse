import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
p=r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloud.dll"
pe=pefile.PE(p,fast_load=True); b=open(p,'rb').read(); base=pe.OPTIONAL_HEADER.ImageBase
for fo in [0x33fcc,0x66217c,0x636273]:
    for s in pe.sections:
        if s.PointerToRawData<=fo<s.PointerToRawData+s.SizeOfRawData:
            va=base+s.VirtualAddress+(fo-s.PointerToRawData); print("\nFO",hex(fo),"VA",hex(va),"sec",s.Name,"rawstart",hex(s.PointerToRawData))
            data=b[fo-0x40:fo+0x100]; md=Cs(CS_ARCH_X86,CS_MODE_64)
            for ins in md.disasm(data,va-0x40): print(hex(ins.address),ins.mnemonic,ins.op_str)
            break
