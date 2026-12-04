from scapy.all import sniff,IP,TCP,Raw
from scapy.sessions import TCPSession
from collections import defaultdict
p=r"D:\deepseekh\jcc_coach\capture\jcc_20261203_231757.pcapng";st=defaultdict(bytearray)
for pk in sniff(offline=p,session=TCPSession):
 if IP not in pk or TCP not in pk:continue
 ip=pk[IP];t=pk[TCP]
 if t.sport==20008 and Raw in pk:st[(ip.src,t.sport,ip.dst,t.dport)].extend(bytes(pk[TCP].payload))
data=bytes(next(iter(st.values())))
print("len",len(data))
cands=[]
for o in range(0,min(2000,len(data)-12)):
 head=int.from_bytes(data[o+6:o+8],'big');body=int.from_bytes(data[o+8:o+12],'big');tot=head+body
 if 12<=tot<=len(data)-o and tot<100000:
  cands.append((o,head,body,tot))
print("cands",len(cands))
for x in cands[:40]: print(x,data[x[0]:x[0]+16].hex())
