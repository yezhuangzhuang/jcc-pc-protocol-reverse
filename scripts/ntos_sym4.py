import ctypes
from ctypes import wintypes as w
dbg=ctypes.WinDLL(r"C:\Windows\System32\dbghelp.dll",use_last_error=True)
class GUID(ctypes.Structure): _fields_=[('Data1',w.DWORD),('Data2',w.WORD),('Data3',w.WORD),('Data4',ctypes.c_ubyte*8)]
class MOD(ctypes.Structure):
 _fields_=[('SizeOfStruct',w.DWORD),('BaseOfImage',ctypes.c_ulonglong),('ImageSize',w.DWORD),('TimeDateStamp',w.DWORD),('CheckSum',w.DWORD),('NumSyms',w.DWORD),('SymType',w.DWORD),('ModuleName',w.WCHAR*32),('ImageName',w.WCHAR*256),('LoadedImageName',w.WCHAR*256),('LoadedPdbName',w.WCHAR*256),('CVSig',w.DWORD),('CVData',w.WCHAR*780),('PdbSig',w.DWORD),('PdbSig70',GUID),('PdbAge',w.DWORD),('PdbUnmatched',w.BOOL),('DbgUnmatched',w.BOOL),('LineNumbers',w.BOOL),('GlobalSymbols',w.BOOL),('TypeInfo',w.BOOL),('SourceIndexed',w.BOOL),('Publics',w.BOOL),('MachineType',w.DWORD),('Reserved',w.DWORD)]
h=0x1001
print('init',dbg.SymInitializeW(h,None,False),ctypes.get_last_error())
p=r"C:\Windows\System32\ntoskrnl.exe"
base=dbg.SymLoadModuleExW(h,0,p,None,0,0,0,0)
print('base',hex(base or 0),'err',ctypes.get_last_error())
mi=MOD();mi.SizeOfStruct=ctypes.sizeof(mi)
print('size',ctypes.sizeof(mi))
ok=dbg.SymGetModuleInfoW64(h,base,ctypes.byref(mi))
g=mi.PdbSig70
gstr='%08X%04X%04X%s'%(g.Data1,g.Data2,g.Data3,''.join('%02X'%b for b in g.Data4))
print('ok',ok,'err',ctypes.get_last_error(),'pdb',mi.LoadedPdbName,'age',mi.PdbAge,'guid',gstr,'ts',hex(mi.TimeDateStamp))
