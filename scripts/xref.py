import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_MEM
from capstone.x86 import X86_REG_RIP
p=r"D:\Program Files\jkchess\Game\x64\package\GameAssembly.dll"
pe=pefile.PE(p, fast_load=True)
target=0x18945b31c
md=Cs(CS_ARCH_X86, CS_MODE_64); md.detail=True
for name in [b'.text', b'.il2cpp']:
    sec=next((s for s in pe.sections if s.Name.rstrip(b'\x00')==name),None)
    if not sec: continue
    data=open(p,'rb').read()[sec.PointerToRawData:sec.PointerToRawData+sec.SizeOfRawData]
    base=pe.OPTIONAL_HEADER.ImageBase+sec.VirtualAddress
    print('scan',name,len(data),hex(base),flush=True)
    hits=[]; n=0
    for insn in md.disasm(data,base):
        n+=1
        for op in insn.operands:
            if op.type==CS_OP_MEM and op.mem.base==X86_REG_RIP:
                tgt=insn.address+insn.size+op.mem.disp
                if abs(tgt-target)<0x40:
                    hits.append((insn.address,insn.mnemonic,insn.op_str,tgt))
                    if len(hits)>=20: break
            if len(hits)>=20: break
        if len(hits)>=20: break
    print('insns',n,'hits',[(hex(a),m,o,hex(t)) for a,m,o,t in hits],flush=True)
