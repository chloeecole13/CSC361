import struct
import sys
import math
from collections import defaultdict
from datetime import datetime

# Protocol numbers
PROTOCOL_ICMP = 1
PROTOCOL_UDP = 17

# ICMP types
ICMP_ECHO_REPLY = 0
ICMP_DEST_UNREACHABLE = 3
ICMP_ECHO_REQUEST = 8
ICMP_TIME_EXCEEDED = 11

# UDP port range for traceroute
TRACEROUTE_PORT_MIN = 33434
TRACEROUTE_PORT_MAX = 33529

class IPHeader:
    """Represents an IP header"""
    def __init__(self):
        self.version = 0
        self.header_length = 0
        self.total_length = 0
        self.identification = 0
        self.flags = 0
        self.fragment_offset = 0
        self.ttl = 0
        self.protocol = 0
        self.src_ip = ""
        self.dst_ip = ""
        self.payload = b""
    
    def is_fragment(self):
        """Check if this is a fragmented packet"""
        mf_flag = (self.flags >> 1) & 1  # More Fragments flag
        print(mf_flag == 1)
        return mf_flag == 1 or self.fragment_offset > 0
    
    def is_last_fragment(self):
        """Check if this is the last fragment"""
        mf_flag = (self.flags >> 1) & 1
        return mf_flag == 0 and self.fragment_offset > 0
    
class Packet:
    """Represents a complete packet with timestamp"""
    def __init__(self, timestamp, ip_header, transport_data):
        self.timestamp = timestamp
        self.ip_header = ip_header
        self.transport_data = transport_data

class UDPData:
    """Represents UDP header data"""
    def __init__(self, src_port, dst_port, payload):
        self.src_port = src_port
        self.dst_port = dst_port
        self.payload = payload

class ICMPData:
    """Represents ICMP header data"""
    def __init__(self, icmp_type, code, identifier=0, sequence=0, payload=b""):
        self.type = icmp_type
        self.code = code
        self.identifier = identifier
        self.sequence = sequence
        self.payload = payload
        self.embedded_ip = None  # For ICMP errors


def parse_pcap_global_header(data):
    """
    Parse the PCAP global header (24 bytes)
    Returns: (magic_number, network_type, offset_after_header)
    """
    if len(data) < 24:
        raise ValueError("File too small to contain PCAP header")
    
    # Read magic number to determine endianness
    magic = struct.unpack('>I', data[0:4])[0]
    
    if magic == 0xa1b2c3d4:
        endian = '>'  # Big-endian
        ts_resolution = 'micro'
    elif magic == 0xd4c3b2a1:
        endian = '<'  # Little-endian
        ts_resolution = 'micro'
    elif magic == 0xa1b23c4d:
        endian = '>'  # Big-endian
        ts_resolution = 'nano'
    elif magic == 0x4d3cb2a1:
        endian = '<'  # Little-endian
        ts_resolution = 'nano'
    else:
        raise ValueError(f"Invalid PCAP magic number: {hex(magic)}")
    
    # Parse the rest of global header
    fmt = f'{endian}IHHiIII'
    (magic, version_major, version_minor, thiszone, 
     sigfigs, snaplen, network) = struct.unpack(fmt, data[0:24])
    
    return magic, ts_resolution, network, 24, endian

def parse_pcap_packet_header(data, offset, endian, ts_resolution):
    """
    Parse a single PCAP packet header (16 bytes)
    Returns: (timestamp, packet_length, new_offset)
    """
    if offset + 16 > len(data):
        return None, None, offset
    
    fmt = f'{endian}IIII'
    (ts_sec, ts_usec, incl_len, orig_len) = struct.unpack(fmt, data[offset:offset+16])
    
    # Convert to timestamp in seconds
    if ts_resolution == 'nano':
        timestamp = ts_sec + (ts_usec / 1000000000.0)  
    else:
        timestamp = ts_sec + (ts_usec / 1000000.0)
    
    return timestamp, incl_len, offset + 16

def parse_ethernet_header(data, offset):
    """
    Parse Ethernet header (14 bytes)
    Returns: (ether_type, new_offset)
    """
    if offset + 14 > len(data):
        return None, offset
    
    # Ethernet header: dst MAC (6) + src MAC (6) + type (2)
    ether_type = struct.unpack('!H', data[offset+12:offset+14])[0]
    
    return ether_type, offset + 14

def parse_ip_header(data, offset):
    """
    Parse IP header (minimum 20 bytes)
    Returns: (IPHeader object, new_offset)
    """
    if offset + 20 > len(data):
        return None, offset
    
    ip_hdr = IPHeader()
    
    # First byte: version (4 bits) + header length (4 bits)
    version_ihl = struct.unpack('!B', data[offset:offset+1])[0]
    ip_hdr.version = version_ihl >> 4
    ip_hdr.header_length = (version_ihl & 0x0F) * 4  # In bytes
    
    if ip_hdr.version != 4:
        return None, offset  # Only IPv4 supported
    
    # Parse rest of IP header
    ip_bytes = data[offset+1 : offset+20]
    if len(ip_bytes) < 19:
        # Not enough bytes to parse IP header
        return None, offset
    
    (dscp_ecn, total_length, identification, flags_offset, 
     ttl, protocol, checksum) = struct.unpack('!BHHHBBH', ip_bytes[:11])
    
    ip_hdr.total_length = total_length
    ip_hdr.identification = identification
    ip_hdr.flags = flags_offset >> 13  # Top 3 bits
    ip_hdr.fragment_offset = (flags_offset & 0x1FFF) * 8  # In bytes
    ip_hdr.ttl = ttl
    ip_hdr.protocol = protocol
    
    # Parse source and destination IP addresses
    src_ip_bytes = struct.unpack('!4B', data[offset+12:offset+16])
    dst_ip_bytes = struct.unpack('!4B', data[offset+16:offset+20])
    
    ip_hdr.src_ip = '.'.join(map(str, src_ip_bytes))
    ip_hdr.dst_ip = '.'.join(map(str, dst_ip_bytes))
    
    # Extract payload (after IP header)
    payload_offset = offset + ip_hdr.header_length
    payload_length = ip_hdr.total_length - ip_hdr.header_length
    ip_hdr.payload = data[payload_offset:payload_offset + payload_length]
    
    return ip_hdr, payload_offset

def parse_udp_header(data):
    """
    Parse UDP header (8 bytes)
    Returns: UDPData object
    """
    if len(data) < 8:
        return None
    
    src_port, dst_port, length, checksum = struct.unpack('!HHHH', data[0:8])
    payload = data[8:]
    
    return UDPData(src_port, dst_port, payload)

def parse_icmp_header(data):
    """
    Parse ICMP header (minimum 8 bytes)
    Returns: ICMPData object
    """
    if len(data) < 8:
        return None
    
    icmp_type, code, checksum = struct.unpack('!BBH', data[0:4])
    
    icmp_data = ICMPData(icmp_type, code)
    
    # Parse type-specific fields
    if icmp_type in [ICMP_ECHO_REQUEST, ICMP_ECHO_REPLY]:
        # Echo request/reply: identifier (2 bytes) + sequence (2 bytes)
        identifier, sequence = struct.unpack('!HH', data[4:8])
        icmp_data.identifier = identifier
        icmp_data.sequence = sequence
        icmp_data.payload = data[8:]
        
    elif icmp_type == ICMP_TIME_EXCEEDED or icmp_type == ICMP_DEST_UNREACHABLE:
        # Error message: unused (4 bytes) + IP header + 64 bits of original data
        icmp_data.payload = data[8:]
        
        # Parse embedded IP header
        if len(data) >= 28:  # 8 (ICMP) + 20 (IP header minimum)
            embedded_ip, _ = parse_ip_header(data, 8)
            icmp_data.embedded_ip = embedded_ip
    
    return icmp_data

def read_pcap_file(filename):
    """
    Read and parse entire PCAP file
    Returns: list of Packet objects
    """
    try:
        with open(filename, 'rb') as f:
            data = f.read()
    except IOError as e:
        print(f"Error reading file: {e}")
        sys.exit(1)
    
    # Parse global header
    magic, ts_resolution, network, offset, endian = parse_pcap_global_header(data)
    
    packets = []
    
    # Parse each packet
    while offset < len(data):
        # Parse packet header
        timestamp, packet_len, offset = parse_pcap_packet_header(data, offset, endian, ts_resolution)
        
        if timestamp is None:
            break
        
        # Parse Ethernet header
        ether_type, eth_offset = parse_ethernet_header(data, offset)

        if ether_type != 0x0800:  # Not IPv4
            offset += packet_len
            continue
        
        # Parse IP header
        ip_header, payload_offset = parse_ip_header(data, eth_offset)
        
        if ip_header is None:
            offset += packet_len
            continue
        
        # Parse transport layer based on protocol
        transport_data = None
        
        if ip_header.protocol == PROTOCOL_UDP:
            transport_data = parse_udp_header(ip_header.payload)
        elif ip_header.protocol == PROTOCOL_ICMP:
            transport_data = parse_icmp_header(ip_header.payload)
        
        # Create packet object
        if transport_data:
            packet = Packet(timestamp, ip_header, transport_data)
            packets.append(packet)
        
        # Move to next packet
        offset += packet_len
    
    return packets

def classify_packets(packets):
    """
    Classify packets into outgoing probes and ICMP responses
    Returns: (outgoing_packets, icmp_responses)
    """
    outgoing = []
    icmp_responses = []
    
    for packet in packets:
        ip = packet.ip_header
        transport = packet.transport_data
        
        # Outgoing UDP packets
        if isinstance(transport, UDPData):
            if TRACEROUTE_PORT_MIN <= transport.dst_port <= TRACEROUTE_PORT_MAX:
                outgoing.append(packet)
        
        # Outgoing ICMP Echo requests
        elif isinstance(transport, ICMPData):
            if transport.type == ICMP_ECHO_REQUEST:
                outgoing.append(packet)
            # Incoming ICMP responses
            elif transport.type in [ICMP_TIME_EXCEEDED, ICMP_DEST_UNREACHABLE, ICMP_ECHO_REPLY]:
                icmp_responses.append(packet)
    
    return outgoing, icmp_responses

def extract_ip_addresses(outgoing, responses):
    """
    Extract source, ultimate destination, and intermediate destination IPs
    Returns: (source_ip, ultimate_dest_ip, intermediate_routers_ordered)
    """
    source_ip = None
    ultimate_dest_ip = None
    intermediate_routers = []  # List of (router_ip, timestamp) to preserve order
    seen_routers = set()  # Track routers we've already seen
    
    # Get source IP from first outgoing packet
    if outgoing:
        source_ip = outgoing[0].ip_header.src_ip
    
    # Get ultimate destination IP from outgoing packets
    if outgoing:
        ultimate_dest_ip = outgoing[0].ip_header.dst_ip
    
    # Extract intermediate routers from ICMP Time Exceeded messages
    # Use the ORDER they appear in the trace file (by timestamp)
    for response in responses:
        icmp = response.transport_data
        
        if isinstance(icmp, ICMPData) and icmp.type == ICMP_TIME_EXCEEDED:
            # The router that sent this ICMP error
            router_ip = response.ip_header.src_ip
            
            # Only add each router once (first occurrence)
            if router_ip not in seen_routers:
                seen_routers.add(router_ip)
                intermediate_routers.append((router_ip, response.timestamp))
    
    # Sort by timestamp to get correct hop order
    intermediate_routers.sort(key=lambda x: x[1])
    
    # Remove timestamps, just keep IPs with hop numbers
    ordered_routers = [(ip, i+1) for i, (ip, ts) in enumerate(intermediate_routers)]
    
    return source_ip, ultimate_dest_ip, ordered_routers


def print_ip_addresses(source_ip, ultimate_dest_ip, intermediate_routers):
    """
    Print IP addresses in required format
    """
    print(f"The IP address of the source node: {source_ip}")
    print(f"The IP address of ultimate destination node: {ultimate_dest_ip}")
    print(f"The IP addresses of the intermediate destination nodes:")
    
    for i, (router_ip, hop) in enumerate(intermediate_routers, 1):
        # Print with comma except for last router
        if i < len(intermediate_routers):
            print(f"router {i}: {router_ip},")
        else:
            print(f"router {i}: {router_ip}.")
    
    print()  # Empty line after section

def extract_protocol_values(packets):
    """
    Extract unique protocol values from IP headers
    Returns: set of protocol numbers
    """
    protocols = set()
    
    for packet in packets:
        protocols.add(packet.ip_header.protocol)
    
    return protocols

def print_protocol_values(protocols):
    """
    Print protocol field values in required format
    """
    print("The values in the protocol field of IP headers:")
    
    protocol_names = {
        1: "ICMP",
        17: "UDP"
    }
    
    for proto in sorted(protocols):
        if proto in protocol_names:
            print(f"{proto}: {protocol_names[proto]}")
    
    print()  # Empty line after section

def analyze_fragmentation(outgoing):
    """
    Analyze IP fragmentation in outgoing packets
    Returns: dict of {datagram_id: {'count': n, 'last_offset': offset}}
    """
    # Group packets by IP identification field
    datagrams = defaultdict(list)
    
    for packet in outgoing:
        ip = packet.ip_header
        
        # Group all packets by IP ID
        datagrams[ip.identification].append(packet)
    
    # Analyze each fragmented datagram
    frag_info = {}
    
    for datagram_id, packets in datagrams.items():
        # Check if any packet in this group is a fragment
        is_fragmented = any(p.ip_header.is_fragment() for p in packets)
        
        if is_fragmented:
            # Count fragments
            frag_count = len(packets)
            
            # Find last fragment (flag=0 and offset!=0)
            last_offset = 0
            for packet in packets:
                if packet.ip_header.is_last_fragment():
                    last_offset = packet.ip_header.fragment_offset
                    break
            
            frag_info[datagram_id] = {
                'count': frag_count,
                'last_offset': last_offset
            }
    
    return frag_info

def print_fragmentation_info(frag_info):
    """
    Print fragmentation information in required format
    """
    if not frag_info:
        # No fragmentation found
        print("The number of fragments created from the original datagram is: 0")
        print("The offset of the last fragment is: 0")
        print()
        return
    
    # Print info for each fragmented datagram
    for datagram_id, info in sorted(frag_info.items()):
        print(f"The number of fragments created from the original datagram D{datagram_id} is: {info['count']}")
        print()
        print(f"The offset of the last fragment is: {info['last_offset']}")
        print()
        print()

def match_packets_and_calculate_rtt(outgoing, responses):
    """
    Match outgoing packets with ICMP responses and calculate RTT
    Returns: dict of {router_ip: [list of RTTs in ms]}
    """
    rtt_data = defaultdict(list)
    
    # Determine trace type (Linux UDP or Windows ICMP)
    is_windows_trace = False
    if outgoing and isinstance(outgoing[0].transport_data, ICMPData):
        is_windows_trace = True
    
    # Process each ICMP response
    for response in responses:
        icmp = response.transport_data
        
        if not isinstance(icmp, ICMPData):
            continue
        
        router_ip = response.ip_header.src_ip
        response_time = response.timestamp

        # Only process Time Exceeded and Dest Unreachable messages
        # if icmp.type not in [ICMP_TIME_EXCEEDED, ICMP_DEST_UNREACHABLE]:
        #     continue
        
        # router_ip = response.ip_header.src_ip
        # response_time = response.timestamp
        
        # # Get embedded IP header to find matching outgoing packet(s)
        # if not icmp.embedded_ip:
        #     continue
        
        # embedded_ip = icmp.embedded_ip
        
        # # Match based on trace type
        # if is_windows_trace:
        #     # Windows: Match by ICMP sequence number
        #     matched_packets = match_windows_packets(outgoing, icmp, embedded_ip)
        # else:
        #     # Linux: Match by UDP source port
        #     matched_packets = match_linux_packets(outgoing, icmp, embedded_ip)
        # Handle different ICMP types
        if icmp.type == ICMP_TIME_EXCEEDED or icmp.type == ICMP_DEST_UNREACHABLE:
            # These contain embedded original packet
            if not icmp.embedded_ip:
                continue
            
            embedded_ip = icmp.embedded_ip
            
            # Match based on trace type
            if is_windows_trace:
                matched_packets = match_windows_packets(outgoing, icmp, embedded_ip)
            else:
                matched_packets = match_linux_packets(outgoing, icmp, embedded_ip)
            
            # Calculate RTT for each matched packet
            for outgoing_packet in matched_packets:
                rtt = (response_time - outgoing_packet.timestamp) * 1000  # Convert to ms
                rtt_data[router_ip].append(rtt)
        
        elif icmp.type == ICMP_ECHO_REPLY:
            # Windows traceroute: Echo Reply from ultimate destination
            # Match by sequence number with outgoing ICMP Echo requests
            matched_packets = []
            
            for packet in outgoing:
                if not isinstance(packet.transport_data, ICMPData):
                    continue
                
                icmp_out = packet.transport_data
                
                # Match by sequence number
                if icmp_out.sequence == icmp.sequence:
                    matched_packets.append(packet)

            # Calculate RTT for each matched packet
            for outgoing_packet in matched_packets:
                rtt = (response_time - outgoing_packet.timestamp) * 1000  # Convert to ms
                rtt_data[router_ip].append(rtt)
    
    return rtt_data

def match_linux_packets(outgoing, icmp, embedded_ip):
    """
    Match Linux UDP packets by source port number
    Returns: list of matching outgoing packets
    """
    matched = []
    
    # Get the embedded UDP header from the ICMP payload
    if embedded_ip.protocol != PROTOCOL_UDP:
        return matched
    
    # Parse embedded UDP header
    embedded_udp = parse_udp_header(embedded_ip.payload)
    if not embedded_udp:
        return matched
    
    embedded_src_port = embedded_udp.src_port
    embedded_id = embedded_ip.identification
    
    # Find all outgoing packets that match this source port and IP ID
    for packet in outgoing:
        if not isinstance(packet.transport_data, UDPData):
            continue
        
        udp = packet.transport_data
        ip = packet.ip_header
        
        # Match by source port OR by IP identification (for fragments)
        if udp.src_port == embedded_src_port or ip.identification == embedded_id:
            matched.append(packet)
    
    return matched


def match_windows_packets(outgoing, icmp, embedded_ip):
    """
    Match Windows ICMP packets by sequence number
    Returns: list of matching outgoing packets
    """
    matched = []
    
    # Get the embedded ICMP header from the payload
    if embedded_ip.protocol != PROTOCOL_ICMP:
        return matched
    
    # Parse embedded ICMP header
    embedded_icmp = parse_icmp_header(embedded_ip.payload)
    if not embedded_icmp:
        return matched
    
    embedded_seq = embedded_icmp.sequence
    embedded_id = embedded_ip.identification
    
    # Find all outgoing packets that match this sequence number and IP ID
    for packet in outgoing:
        if not isinstance(packet.transport_data, ICMPData):
            continue
        
        icmp_out = packet.transport_data
        ip = packet.ip_header
        
        # Match by sequence number OR by IP identification (for fragments)
        if icmp_out.sequence == embedded_seq or ip.identification == embedded_id:
            matched.append(packet)
    
    return matched


def calculate_statistics(rtt_list):
    """
    Calculate average and standard deviation of RTT values
    Returns: (avg, std_dev)
    """
    if not rtt_list:
        return 0.0, 0.0
    
    n = len(rtt_list)
    avg = sum(rtt_list) / n
    
    if n < 2:
        return avg, 0.0
    
    variance = sum((x - avg) ** 2 for x in rtt_list) / n
    std_dev = math.sqrt(variance)
    
    return avg, std_dev


def print_rtt_statistics(source_ip, intermediate_routers, ultimate_dest_ip, rtt_data):
    """
    Print RTT statistics in required format
    """
    # Print RTT for each intermediate router (in hop order)
    for router_ip, hop in intermediate_routers:
        if router_ip in rtt_data:
            avg, std_dev = calculate_statistics(rtt_data[router_ip])
            print(f"The avg RTT between {source_ip} and {router_ip} is: {avg:.4f} ms, the s.d. is: {std_dev:.4f} ms")
        else:
            print(f"The avg RTT between {source_ip} and {router_ip} is: 0 ms, the s.d. is: 0 ms")
    
    # Print RTT for ultimate destination
    if ultimate_dest_ip in rtt_data:
        avg, std_dev = calculate_statistics(rtt_data[ultimate_dest_ip])
        print(f"The avg RTT between {source_ip} and {ultimate_dest_ip} is: {avg:.4f} ms, the s.d. is: {std_dev:.4f} ms")
    else:
        print(f"The avg RTT between {source_ip} and {ultimate_dest_ip} is: 0 ms, the s.d. is: 0 ms")
    
    print()

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 parser_test.py <pcap_file>")
        sys.exit(1)

    filename = sys.argv[1]

    packets = read_pcap_file(filename)

    outgoing, responses = classify_packets(packets)

    source_ip, ultimate_dest_ip, intermediate_routers = extract_ip_addresses(outgoing, responses)
    print_ip_addresses(source_ip, ultimate_dest_ip, intermediate_routers)

    all_packets = outgoing + responses
    protocols = extract_protocol_values(all_packets)
    print_protocol_values(protocols)

    frag_info = analyze_fragmentation(outgoing)
    print_fragmentation_info(frag_info)

    rtt_data = match_packets_and_calculate_rtt(outgoing, responses)
    print_rtt_statistics(source_ip, intermediate_routers, ultimate_dest_ip, rtt_data)

    # # Load file into memory
    # with open(filename, 'rb') as f:
    #     data = f.read()

    # print(f"\n--- Parsing PCAP file: {filename} ---")

    # # Parse global header
    # magic, ts_resolution, network, offset, endian = parse_pcap_global_header(data)
    # print(f"Magic number: {hex(magic)}   Endianness: {endian}   Timestamp Scale: {ts_resolution}")
    # print(f"Network type: {network}\n")

    # packet_index = 1

    # # Loop through packets
    # while offset + 16 <= len(data):
    #     timestamp, incl_len, offset = parse_pcap_packet_header(data, offset, endian)

    #     if timestamp is None:
    #         break

    #     packet_end = offset + incl_len
    #     packet_bytes = data[offset:packet_end]
    #     offset = packet_end

    #     print(f"\n===== Packet #{packet_index} =====")
    #     print(f"Timestamp: {timestamp:.6f}   Length: {incl_len} bytes")

    #     # Parse Ethernet
    #     ether_type, eth_offset = parse_ethernet_header(packet_bytes, 0)
    #     print(f"EtherType: {hex(ether_type)}")

    #     # Only handle IPv4 (0x0800)
    #     if ether_type != 0x0800:
    #         print("Not an IPv4 packet. Skipping.")
    #         packet_index += 1
    #         continue

    #     # Parse IP Header
    #     ip_hdr, payload_offset = parse_ip_header(packet_bytes, eth_offset)
    #     if ip_hdr is None:
    #         print("Invalid IP header. Skipping.")
    #         packet_index += 1
    #         continue

    #     print(f"IP: {ip_hdr.src_ip} → {ip_hdr.dst_ip}")
    #     print(f"Protocol: {ip_hdr.protocol}   TTL: {ip_hdr.ttl}")
    #     print(f"Total length: {ip_hdr.total_length}   Header length: {ip_hdr.header_length}")
    #     print(f"Fragment offset: {ip_hdr.fragment_offset}   Flags: {ip_hdr.flags}")
    #     print(f"Is fragment? {ip_hdr.is_fragment()}   Last fragment? {ip_hdr.is_last_fragment()}")

    #     # Parse transport protocol
    #     transport = ip_hdr.payload

    #     if ip_hdr.protocol == PROTOCOL_UDP:
    #         udp = parse_udp_header(transport)
    #         if udp:
    #             print(f"UDP: {udp.src_port} → {udp.dst_port}")
    #             print(f"UDP payload len: {len(udp.payload)} bytes")
    #         else:
    #             print("Malformed UDP header.")

    #     elif ip_hdr.protocol == PROTOCOL_ICMP:
    #         icmp = parse_icmp_header(transport)
    #         if icmp:
    #             print(f"ICMP Type: {icmp.type}   Code: {icmp.code}")

    #             if icmp.type in [ICMP_ECHO_REQUEST, ICMP_ECHO_REPLY]:
    #                 print(f"ICMP Echo: id={icmp.identifier}, seq={icmp.sequence}")

    #             if icmp.embedded_ip:
    #                 print("Embedded IP (from ICMP error):")
    #                 print(f"  {icmp.embedded_ip.src_ip} → {icmp.embedded_ip.dst_ip}")

    #         else:
    #             print("Malformed ICMP header.")

    #     else:
    #         print(f"Unsupported IP protocol: {ip_hdr.protocol}")

    #     packet_index += 1


if __name__ == "__main__":
    main()