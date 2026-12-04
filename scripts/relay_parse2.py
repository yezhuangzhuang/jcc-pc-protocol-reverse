from scapy.all import sniff,IP,TCP,Raw
from scapy.sessions import TCPSession
from collections import defaultdict
p=r"D:\deepseekh\jcc_coach\capture\jcc_20261203_231757.pcapng";st=defaultdict(bytearray)
for pk in sniff(offline=p,session=TCPSession):
 if IP not in pk or TCP not in pk:continue
 ip=pk[IP];t=pk[TCP]
 if t.sport==20008 and Raw in pk:st[(ip.src,t.sport,ip.dst,t.dport)].extend(bytes(pk[TCP].payload))
data=bytes(next(iter(st.values())))
for base in [4,0,6,8,10]:
 off=base;bufs=[]
 while off+6<=len(data) and len(bufs)<20:
  obj=int.from_bytes(data[off:off+4],'little');rlen=int.from_bytes(data[off+4:off+6],'little')
  if rlen>1024 or off+6+rlen+9>len(data):break
  buf=data[off+6:off+6+rlen];lev=data[off+6+rlen];ts=int.from_bytes(data[off+6+rlen+1:off+6+rlen+9],'little')
  bufs.append((off,obj,rlen,lev,ts,buf));off+=6+rlen+1+8
 print("\nBASE",base,"frames",len(bufs),"end",off)
 for b in bufs[:5]:print(b[:5],b[5][:80].hex(),''.join(chr(c) if 32<=c<127 else '.' for c in b[5][:80]))
