import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
p=r"D:\Program Files\jkchess\Game\jkchess_hd_Data\Plugins\GCloud.dll"
pe=pefile.PE(p,fast_load=True);b=open(p,'rb').read();base=pe.OPTIONAL_HEADER.ImageBase
t=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text')
def off(va): return t.PointerToRawData+(va-(base+t.VirtualAddress))
for start in [0x1806ed300,0x1806ed400,0x1806ed450,0x1806ed4a0]:
 md=Cs(CS_ARCH_X86,CS_MODE_64)
 print("\nSTART",hex(start))
 for ins in md.disasm(b[off(start):off(start)+0x80],start):
  print(hex(ins.address),ins.mnemonic,ins.op_str)
