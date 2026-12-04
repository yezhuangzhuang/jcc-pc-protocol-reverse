import ctypes, os, sys
from ctypes import wintypes as w
dbg=ctypes.WinDLL(r"C:\Windows\System32\dbghelp.dll",use_last_error=True)
class GUID(ctypes.Structure): _fields_=[('Data1',w.DWORD),('Data2',w.WORD),('Data3',w.WORD),('Data4',ctypes.c_ubyte*8)]
class MODINFO(ctypes.Structure):
 _fields_=[('SizeOfStruct',w.DWORD),('BaseOfDll',ctypes.c_ulonglong),('ImageSize',w.DWORD),('CheckSum',w.DWORD),('TimeDateStamp',w.DWORD),('Signature',w.DWORD),('PdbSig',GUID),('PdbAge',w.DWORD),('PdbLoaded',w.BOOL),('PdbFileName',w.WCHAR*260)]
h=0x1001
p=r"C:\Windows\System32\ntoskrnl.exe"
print('init',dbg.SymInitializeW(h,None,False),ctypes.get_last_error())
base=dbg.SymLoadModuleExW(h,0,p,None,0,0,0,0)
print('loadbase',hex(base or 0),'err',ctypes.get_last_error())
mi=MODINFO();mi.SizeOfStruct=ctypes.sizeof(mi)
ok=dbg.SymGetModuleInfoW64(h,base,ctypes.byref(mi))
sig=mi.PdbSig
g='%08X%04X%04X%s'%(sig.Data1,sig.Data2,sig.Data3,''.join('%02X'%b for b in sig.Data4))
print('ok',ok,'err',ctypes.get_last_error(),'pdb',mi.PdbFileName,'age',mi.PdbAge,'guid',g,'ts',hex(mi.TimeDateStamp))
print('SYMBOL',g,mi.PdbAge)
