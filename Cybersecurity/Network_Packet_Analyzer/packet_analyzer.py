
from scapy.all import *

print("NETWORK PACKET ANALYZER")
print("-----------------------")

protocol_count={"TCP":0,"UDP":0,"ICMP":0,"ICMPv6":0,"IGMP":0,"Other":0}

def analyze_packet(packet):

    # Extract IP addresses
    if IP in packet:
        source = packet[IP].src
        destination = packet[IP].dst

    elif IPv6 in packet:
        source = packet[IPv6].src
        destination = packet[IPv6].dst

    else:
        return

    # Identify protocol
    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    elif ICMP in packet:
        protocol = "ICMP"
        source_port = "-"
        destination_port = "-"

    elif ICMPv6 in packet:
        protocol = "ICMPv6"
        source_port = "-"
        destination_port = "-"

    elif IGMP in packet:
        protocol = "IGMP"
        source_port = "-"
        destination_port = "-"

    else:
        protocol = "Other"
        source_port = "-"
        destination_port = "-"

    protocol_count[protocol]+=1

    # Calculate packet size
    size = len(packet)

# Extract packet data
    if TCP in packet and packet[TCP].payload:
        data = bytes(packet[TCP].payload)

    elif UDP in packet and packet[UDP].payload:
        data = bytes(packet[UDP].payload)

    else:
        data = b""

    # Display packet information
    print("\nPacket Captured")
    print("-----------------------")
    print("Source IP      :", source)
    print("Destination IP :", destination)
    print("Protocol       :", protocol)
    print("Source Port    :", source_port)
    print("Destination Port:", destination_port)
    print("Packet Size    :", size, "bytes")
    if data:
        print("Packet Data    :", data[:30].hex())
    else:
        print("Packet Data    : No payload")


print("Capturing 10 packets...\n")

packets = sniff(count=10, prn=analyze_packet)
print("\nPROTOCOL STATISTICS")
print("----------------------")
for protocol,count in protocol_count.items():
    print(protocol,":",count)
total=sum(protocol_count.values())
print("\n PROTOCOL PERCENTAGES")
print("-------------------------")
if total>0:
    for protocol,count in protocol_count.items():
        percentage=(count/total)*100
        print(protocol,":",round(percentage,2),"%")
else:
    print("No IP packets were analyzed." \
    "")

print("\nPacket capturing completed!")
