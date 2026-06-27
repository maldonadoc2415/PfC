import scapy.all as scapy
import ipaddress

ports = [*range(1,65636)]
def SynScan(host):
  ans,unans = scapy.sr(
    scapy.IP(dst=host)/scapy.TCP(sport=33333,dport=ports,flags="S"),
    timeout=2,verbose=0
  )
  print("Open ports at %s:" % host)
  for (s,r,) in ans:
    if s[scapy.TCP].dport == r[scapy.TCP].sport and r[scapy.TCP].flags=="SA":
      print(s[scapy.TCP].dport)
def DNSScan(host):
   ans,unans = scapy.sr(
   scapy.IP(dst=host)/
   scapy.UDP(dport=53)/
   scapy.DNS(rd=1,qd=scapy.DNSQR(qname="google.com"))
   ,timeout=2,verbose=0)
   if ans and ans[scapy.UDP]:
     print("DNS Server at %s"%host)
 
host = input("Enter IP Address: ")
try:
 ipaddress.ip_address(host)
except:
 print("Invalid address")
 exit(-1)

SynScan(host)
DNSScan(host)