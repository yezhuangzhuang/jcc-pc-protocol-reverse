from scapy.all import sniff,IP,TCP,Raw
from scapy.sessions import TCPSession
from collections import defaultdict
p=r"D:\deepseekh\jcc_coach\capture\jcc_20261203_231757.pcapng";st=defaultdict(bytearray)
for pk in sniff(offline=p,session=TCPSession):
 if IP not in pk or TCP not in pk:continue
 ip=pk[IP];t=pk[TCP]
 if t.sport==20008 and Raw in pk:st[(ip.src,t.sport,ip.dst,t.dport)].extend(bytes(pk[TCP].payload))
data=bytes(next(iter(st.values())))
print("len",len(data),"head",data[:80].hex())
def score(b):return sum(1 for c in b if 32<=c<127 or c in (9,10,13))/len(b) if b else 0
for base in range(0,40):
 off=base; bufs=[]; ok=True
 while off+6<=len(data):
  obj=int.from_bytes(data[off:off+4],'little'); rlen=int.from_bytes(data[off+4:off+6],'little')
  if rlen>1024 or off+6+rlen+9>len(data): ok=False; break
  buf=data[off+6:off+6+rlen]
  lev=data[off+6+rlen]; ts=int.from_bytes(data[off+6+rlen+1:off+6+rlen+9],'little')
  bufs.append((off,obj,rlen,lev,ts,buf))
  off+=6+rlen+1+8
  if len(bufs)>200:break
 if ok and len(bufs)>5:
  print("\nBASE",base,"frames",len(bufs),"end",off)
  for b in bufs[:5]: print(b[:5],b[5][:60].hex(),''.join(chr(c) if 32<=c<127 else '.' for c in b[5][:60]),"score",round(score(b[5]),2))
