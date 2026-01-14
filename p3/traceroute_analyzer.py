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
        return (self.flags == 1) or (self.fragment_offset != 0)

    def is_last_fragment(self):
        """Check if this is the last fragment"""
        mf_flag = ((self.flags & 0x1) == 0)
        return (self.flags == 0) and (self.fragment_offset != 0)
    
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
        self.embedded_ip = None


def parse_pcap_global_header(data):
    """
    Parse the PCAP global header (24 bytes)
    Returns: (magic_number, network_type, offset_after_header)
    """
    if len(data) < 24:
        raise ValueError("File too small to contain PCAP header")
    
    magic = struct.unpack('>I', data[0:4])[0]
    
    if magic == 0xa1b2c3d4:
        endian = '>'
        ts_resolution = 'micro'
    elif magic == 0xd4c3b2a1:
        endian = '<'
        ts_resolution = 'micro'
    elif magic == 0xa1b23c4d:
        endian = '>'
        ts_resolution = 'nano'
    elif magic == 0x4d3cb2a1:
        endian = '<'
        ts_resolution = 'nano'
    else:
        raise ValueError(f"Invalid PCAP magic number: {hex(magic)}")
    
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
    
    version_ihl = struct.unpack('!B', data[offset:offset+1])[0]
    ip_hdr.version = version_ihl >> 4
    ip_hdr.header_length = (version_ihl & 0x0F) * 4
    
    if ip_hdr.version != 4:
        return None, offset
    
    ip_bytes = data[offset+1 : offset+20]
    if len(ip_bytes) < 19:
        return None, offset
    
    (dscp_ecn, total_length, identification, flags_offset, 
     ttl, protocol, checksum) = struct.unpack('!BHHHBBH', ip_bytes[:11])
    
    ip_hdr.total_length = total_length
    ip_hdr.identification = identification
    ip_hdr.flags = flags_offset >> 13
    ip_hdr.fragment_offset = (flags_offset & 0x1FFF) * 8
    ip_hdr.ttl = ttl
    ip_hdr.protocol = protocol
    
    src_ip_bytes = struct.unpack('!4B', data[offset+12:offset+16])
    dst_ip_bytes = struct.unpack('!4B', data[offset+16:offset+20])
    
    ip_hdr.src_ip = '.'.join(map(str, src_ip_bytes))
    ip_hdr.dst_ip = '.'.join(map(str, dst_ip_bytes))
    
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
    
    if icmp_type in [ICMP_ECHO_REQUEST, ICMP_ECHO_REPLY]:
        identifier, sequence = struct.unpack('!HH', data[4:8])
        icmp_data.identifier = identifier
        icmp_data.sequence = sequence
        icmp_data.payload = data[8:]
        
    elif icmp_type == ICMP_TIME_EXCEEDED or icmp_type == ICMP_DEST_UNREACHABLE:
        icmp_data.payload = data[8:]
        
        if len(data) >= 28:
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
    
    magic, ts_resolution, network, offset, endian = parse_pcap_global_header(data)
    
    packets = []
    
    while offset < len(data):
        timestamp, packet_len, offset = parse_pcap_packet_header(data, offset, endian, ts_resolution)
        
        if timestamp is None:
            break
        
        ether_type, eth_offset = parse_ethernet_header(data, offset)

        if ether_type != 0x0800:
            offset += packet_len
            continue
        
        ip_header, payload_offset = parse_ip_header(data, eth_offset)
        
        if ip_header is None:
            offset += packet_len
            continue
        
        transport_data = None
        
        if ip_header.protocol == PROTOCOL_UDP:
            transport_data = parse_udp_header(ip_header.payload)
        elif ip_header.protocol == PROTOCOL_ICMP:
            transport_data = parse_icmp_header(ip_header.payload)
        
        if transport_data:
            packet = Packet(timestamp, ip_header, transport_data)
            packets.append(packet)
        
        offset += packet_len
    
    return packets

def classify_packets(packets):
    """
    Classify packets into outgoing probes and ICMP responses
    Returns: (outgoing_packets, icmp_responses)
    """
    outgoing = []
    icmp_responses = []
    
    source_ip = None
    for packet in packets:
        ip = packet.ip_header
        transport = packet.transport_data
        
        if isinstance(transport, UDPData) or (isinstance(transport, ICMPData) and transport.type == ICMP_ECHO_REQUEST):
            source_ip = ip.src_ip
            break
    
    accepted_ids = set()
    
    for packet in packets:
        ip = packet.ip_header
        transport = packet.transport_data
        
        if ip.src_ip == source_ip and ip.is_fragment():
            if ip.identification in accepted_ids:
                outgoing.append(packet)
                continue

        # Next: normal UDP probe packets
        if isinstance(transport, UDPData) and ip.src_ip == source_ip:
            if TRACEROUTE_PORT_MIN <= transport.dst_port <= TRACEROUTE_PORT_MAX:
                outgoing.append(packet)
                accepted_ids.add(ip.identification)
                continue
        
        if isinstance(transport, ICMPData):
            if transport.type == ICMP_ECHO_REQUEST:
                outgoing.append(packet)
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
    
    if outgoing:
        source_ip = outgoing[0].ip_header.src_ip
        ultimate_dest_ip = outgoing[0].ip_header.dst_ip
    
    router_info = []
    
    for packet_index, response in enumerate(responses):
        icmp = response.transport_data
        
        if isinstance(icmp, ICMPData) and (icmp.type == ICMP_TIME_EXCEEDED or icmp.type == ICMP_DEST_UNREACHABLE):
            if not icmp.embedded_ip:
                continue
                
            router_ip = response.ip_header.src_ip
            embedded_ip = icmp.embedded_ip
            
            if router_ip == ultimate_dest_ip:
                continue
            
            matching_outgoing = None
            
            if embedded_ip.protocol == PROTOCOL_UDP:
                embedded_udp = parse_udp_header(embedded_ip.payload)
                if embedded_udp:
                    for out_pkt in outgoing:
                        if (isinstance(out_pkt.transport_data, UDPData) and 
                            out_pkt.transport_data.src_port == embedded_udp.src_port and
                            out_pkt.ip_header.dst_ip == embedded_ip.dst_ip):
                            matching_outgoing = out_pkt
                            break
            
            elif embedded_ip.protocol == PROTOCOL_ICMP:
                embedded_icmp = parse_icmp_header(embedded_ip.payload)
                if embedded_icmp:
                    for out_pkt in outgoing:
                        if (isinstance(out_pkt.transport_data, ICMPData) and
                            out_pkt.transport_data.sequence == embedded_icmp.sequence and
                            out_pkt.ip_header.dst_ip == embedded_ip.dst_ip):
                            matching_outgoing = out_pkt
                            break
            
            if not matching_outgoing:
                for out_pkt in outgoing:
                    if (out_pkt.ip_header.identification == embedded_ip.identification and
                        out_pkt.ip_header.dst_ip == embedded_ip.dst_ip):
                        matching_outgoing = out_pkt
                        break
            
            if matching_outgoing:
                ttl_sent = matching_outgoing.ip_header.ttl
                router_info.append((router_ip, ttl_sent, packet_index))
    
    seen = set()
    unique_router_info = []
    
    for router_ip, ttl, packet_index in router_info:
        key = (router_ip, ttl)
        if key not in seen:
            seen.add(key)
            unique_router_info.append((router_ip, ttl, packet_index))
    
    unique_router_info.sort(key=lambda x: (x[1], x[2]))
    
    intermediate_routers = [(ip, ttl) for ip, ttl, _ in unique_router_info]
    
    return source_ip, ultimate_dest_ip, intermediate_routers

def print_ip_addresses(source_ip, ultimate_dest_ip, intermediate_routers):
    """
    Print IP addresses in required format
    """
    print(f"The IP address of the source node: {source_ip}")
    print(f"The IP address of ultimate destination node: {ultimate_dest_ip}")
    print(f"The IP addresses of the intermediate destination nodes:")
    
    for i, (router_ip, hop) in enumerate(intermediate_routers, 1):
        if i < len(intermediate_routers):
            print(f"\trouter {i}: {router_ip},")
        else:
            print(f"\trouter {i}: {router_ip}.")
    
    print()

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
    
    print()

def analyze_fragmentation(outgoing):
    """
    Analyze IP fragmentation in outgoing packets
    Returns: dict of {datagram_id: {'count': n, 'last_offset': offset}}
    """
    datagrams = defaultdict(list)
    
    for packet in outgoing:
        ip = packet.ip_header
        datagrams[ip.identification].append(packet)
        
    frag_info = {}
    
    for datagram_id, packets in datagrams.items():
        is_fragmented = any(p.ip_header.is_fragment() for p in packets)
        
        if is_fragmented:
            frag_count = len(packets)
            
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
        print("The number of fragments created from the original datagram is: 0")
        print("The offset of the last fragment is: 0")
        print()
        return
    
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
    
    is_windows_trace = False
    if outgoing and isinstance(outgoing[0].transport_data, ICMPData):
        is_windows_trace = True
    
    for response in responses:
        icmp = response.transport_data
        
        if not isinstance(icmp, ICMPData):
            continue
        
        router_ip = response.ip_header.src_ip
        response_time = response.timestamp

        if icmp.type == ICMP_TIME_EXCEEDED or icmp.type == ICMP_DEST_UNREACHABLE:
            if not icmp.embedded_ip:
                continue
            
            embedded_ip = icmp.embedded_ip
            
            if is_windows_trace:
                matched_packets = match_windows_packets(outgoing, icmp, embedded_ip)
            else:
                matched_packets = match_linux_packets(outgoing, icmp, embedded_ip)
            
            for outgoing_packet in matched_packets:
                rtt = (response_time - outgoing_packet.timestamp) * 1000
                rtt_data[router_ip].append(rtt)
        
        elif icmp.type == ICMP_ECHO_REPLY:
            matched_packets = []
            
            for packet in outgoing:
                if not isinstance(packet.transport_data, ICMPData):
                    continue
                
                icmp_out = packet.transport_data
                
                if icmp_out.sequence == icmp.sequence:
                    matched_packets.append(packet)

            for outgoing_packet in matched_packets:
                rtt = (response_time - outgoing_packet.timestamp) * 1000
                rtt_data[router_ip].append(rtt)
    
    return rtt_data

def match_linux_packets(outgoing, icmp, embedded_ip):
    """
    Match Linux UDP packets by source port number
    Returns: list of matching outgoing packets
    """
    matched = []
    
    if embedded_ip.protocol != PROTOCOL_UDP:
        return matched
    
    embedded_udp = parse_udp_header(embedded_ip.payload)
    if not embedded_udp:
        return matched
    
    embedded_src_port = embedded_udp.src_port
    embedded_id = embedded_ip.identification
    
    for packet in outgoing:
        if not isinstance(packet.transport_data, UDPData):
            continue
        
        udp = packet.transport_data
        ip = packet.ip_header
        
        if udp.src_port == embedded_src_port or ip.identification == embedded_id:
            matched.append(packet)
    
    return matched


def match_windows_packets(outgoing, icmp, embedded_ip):
    """
    Match Windows ICMP packets by sequence number
    Returns: list of matching outgoing packets
    """
    matched = []
    
    if embedded_ip.protocol != PROTOCOL_ICMP:
        return matched
    
    embedded_icmp = parse_icmp_header(embedded_ip.payload)
    if not embedded_icmp:
        return matched
    
    embedded_seq = embedded_icmp.sequence
    embedded_id = embedded_ip.identification
    
    for packet in outgoing:
        if not isinstance(packet.transport_data, ICMPData):
            continue
        
        icmp_out = packet.transport_data
        ip = packet.ip_header
        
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
    for router_ip, hop in intermediate_routers:
        if router_ip in rtt_data:
            avg, std_dev = calculate_statistics(rtt_data[router_ip])
            print(f"The avg RTT between {source_ip} and {router_ip} is: {avg:.6f} ms, the s.d. is: {std_dev:.6f} ms")
        else:
            print(f"The avg RTT between {source_ip} and {router_ip} is: 0 ms, the s.d. is: 0 ms")
    
    if ultimate_dest_ip in rtt_data:
        avg, std_dev = calculate_statistics(rtt_data[ultimate_dest_ip])
        print(f"The avg RTT between {source_ip} and {ultimate_dest_ip} is: {avg:.6f} ms, the s.d. is: {std_dev:.6f} ms")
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


if __name__ == "__main__":
    main()