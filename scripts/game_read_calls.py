import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
p=r"D:\Program Files\jkchess\Game\jkchess_hd_Data\Plugins\GCloud.dll"
pe=pefile.PE(p,fast_load=True);b=open(p,'rb').read();base=pe.OPTIONAL_HEADER.ImageBase
t=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text')
def off(va): return t.PointerToRawData+(va-(base+t.VirtualAddress))
start=0x1806ed700;end=0x1806ee300
md=Cs(CS_ARCH_X86,CS_MODE_64)
for ins in md.disasm(b[off(start):off(end)],start):
 if ins.mnemonic=='call':
  tgt=int(ins.op_str,16) if ins.op_str.startswith('0x') else 0
  print(hex(ins.address),'call',ins.op_str)
