from scapy.layers.inet import IP, TCP, UDP, ICMP

def analyze_packet(packet):
    print("\n📦 Packet Captured")

    if packet.haslayer(IP):
        ip_layer = packet[IP]
        print(f"🌐 Source IP: {ip_layer.src}")
        print(f"🌐 Destination IP: {ip_layer.dst}")

        # TCP
        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            print("🔵 Protocol: TCP")
            print(f"   Source Port: {tcp_layer.sport}")
            print(f"   Destination Port: {tcp_layer.dport}")

        # UDP
        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            print("🟢 Protocol: UDP")
            print(f"   Source Port: {udp_layer.sport}")
            print(f"   Destination Port: {udp_layer.dport}")

        # ICMP
        elif packet.haslayer(ICMP):
            print("🟡 Protocol: ICMP")

        else:
            print("⚪ Protocol: Other")