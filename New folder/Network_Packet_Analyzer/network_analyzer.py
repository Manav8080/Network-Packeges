
from scapy.all import sniff, IP, TCP, UDP, ICMP

def analyze_packet(packet):

    if IP in packet:
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        if TCP in packet:
            protocol = "TCP"
        elif UDP in packet:
            protocol = "UDP"
        elif ICMP in packet:
            protocol = "ICMP"
        else:
            protocol = "Other"

        print("\n----- Network Packet -----")
        print("Source IP:", source_ip)
        print("Destination IP:", destination_ip)
        print("Protocol:", protocol)
        print("Packet Length:", len(packet))
        print("Packet Data:", packet.summary())
        print("--------------------------")

print("Network Packet Analyzer Started...")
print("Capturing packets... Press CTRL+C to stop.")

sniff(prn=analyze_packet, count=20, store=False)
