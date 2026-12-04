from scapy.all import sniff,IP,TCP,Raw
from scapy.sessions import TCPSession
from collections import defaultdict
p=r"D:\deepseekh\jcc_coach\capture\jcc_20261203_231757.pcapng";st=defaultdict(bytearray)
for pk in sniff(offline=p,session=TCPSession):
 if IP not in pk or TCP not in pk:continue
 ip=pk[IP];t=pk[TCP]
 if t.sport==20008 and Raw in pk:st[(ip.src,t.sport,ip.dst,t.dport)].extend(bytes(pk[TCP].payload))
data=bytes(next(iter(st.values())))
for o in range(0,2000):
 if o+12>len(data):break
 h=int.from_bytes(data[o+6:o+8],'big');b=int.from_bytes(data[o+8:o+12],'big');tot=h+b
 if tot in (606,607,1213,1214,614,300,307):
  print(o,h,b,tot,data[o:o+16].hex())
