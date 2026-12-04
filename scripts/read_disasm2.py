import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
p=r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloud.dll"
pe=pefile.PE(p,fast_load=True);b=open(p,'rb').read();base=pe.OPTIONAL_HEADER.ImageBase
t=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text')
def off(va): return t.PointerToRawData+(va-(base+t.VirtualAddress))
md=Cs(CS_ARCH_X86,CS_MODE_64)
for ins in md.disasm(b[off(0x180b0e040):off(0x180b0e120)],0x180b0e040):
 print(hex(ins.address),ins.mnemonic,ins.op_str)
