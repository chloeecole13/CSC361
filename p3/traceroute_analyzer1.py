#!/usr/bin/env python3
"""
CSc 361: Assignment 3 - IP Protocol Analysis
Traceroute Analyzer

This program analyzes IP datagrams from traceroute packet captures.
It extracts IP addresses, analyzes fragmentation, and calculates RTT statistics.

Author: [Your Name]
Date: November 2025
"""

import struct
import sys
import math
from collections import defaultdict
from datetime import datetime


# ============================================================================
# CONSTANTS
# ============================================================================

# Protocol numbers
PROTOCOL_ICMP = 1
PROTOCOL_UDP = 17

# ICMP types
ICMP_ECHO_REPLY = 0
ICMP_DEST_UNREACHABLE = 3
ICMP_ECHO_REQUEST = 8
ICMP_TIME_EXCEEDED = 11

# UDP port range for traceroute (expanded to be more inclusive)
TRACEROUTE_PORT_MIN = 33433
TRACEROUTE_PORT_MAX = 33529


# ============================================================================
# DATA STRUCTURES
# ============================================================================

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
        # flags is 3 bits: [Reserved(bit2) | DF(bit1) | MF(bit0)]
        # MF flag is bit 0 (LSB)
        mf_flag = self.flags & 1  # Get bit 0
        return mf_flag == 1 or self.fragment_offset > 0
    
    def is_last_fragment(self):
        """Check if this is the last fragment"""
        # Last fragment has MF=0 but offset > 0
        mf_flag = self.flags & 1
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


# ============================================================================
# PCAP PARSING FUNCTIONS
# ============================================================================

def parse_pcap_global_header(data):
    """
    Parse the PCAP global header (24 bytes)
    Returns: (magic_number, network_type, offset_after_header)
    """
    if len(data) < 24:
        raise ValueError("File too small to contain PCAP header")
    
    # Read magic number to determine endianness
    magic = struct.unpack('I', data[0:4])[0]
    
    if magic == 0xa1b2c3d4:
        endian = '>'  # Big-endian
    elif magic == 0xd4c3b2a1:
        endian = '<'  # Little-endian
    else:
        raise ValueError(f"Invalid PCAP magic number: {hex(magic)}")
    
    # Parse the rest of global header
    fmt = f'{endian}IHHiIII'
    (magic, version_major, version_minor, thiszone, 
     sigfigs, snaplen, network) = struct.unpack(fmt, data[0:24])
    
    return magic, network, 24, endian


def parse_pcap_packet_header(data, offset, endian, ts_resolution):
    """
    Parse a single PCAP packet header (16 bytes)
    Returns: (timestamp, packet_length, new_offset)
    """
    if offset + 16 > len(data):
        return None, None, offset
    
    fmt = f'{endian}IIII'
    (ts_sec, ts_usec, incl_len, orig_len) = struct.unpack(fmt, data[offset:offset+16])
    
    # Convert to timestamp in seconds based on resolution
    if ts_resolution == 'nano':
        timestamp = ts_sec + (ts_usec / 1000000000.0)  # nanoseconds
    else:
        timestamp = ts_sec + (ts_usec / 1000000.0)  # microseconds
    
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
    (dscp_ecn, total_length, identification, flags_offset, 
     ttl, protocol, checksum) = struct.unpack('!BHHBBH', data[offset+1:offset+12])
    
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


# ============================================================================
# PACKET EXTRACTION
# ============================================================================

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
        # Parse packet header (pass ts_resolution)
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


# ============================================================================
# PACKET CLASSIFICATION
# ============================================================================

def classify_packets(packets):
    """
    Classify packets into outgoing probes and ICMP responses
    Returns: (outgoing_packets, icmp_responses)
    """
    outgoing = []
    icmp_responses = []
    
    # First pass: identify source IP from any outgoing traffic
    source_ip = None
    for packet in packets:
        ip = packet.ip_header
        transport = packet.transport_data
        
        if isinstance(transport, UDPData) or (isinstance(transport, ICMPData) and transport.type == ICMP_ECHO_REQUEST):
            source_ip = ip.src_ip
            break
    
    # Track IP IDs of accepted UDP packets (for matching fragments)
    accepted_ids = set()
    
    for packet in packets:
        ip = packet.ip_header
        transport = packet.transport_data
        
        # Outgoing UDP packets (Linux traceroute)
        if isinstance(transport, UDPData):
            # Check if this is FROM the source (outgoing)
            if source_ip and ip.src_ip == source_ip:
                # Accept if in traceroute port range
                if TRACEROUTE_PORT_MIN <= transport.dst_port <= TRACEROUTE_PORT_MAX:
                    outgoing.append(packet)
                    accepted_ids.add(ip.identification)
        
        # Also accept UDP fragments from source even without UDP header
        # (Fragments after the first don't have complete UDP headers)
        elif ip.protocol == PROTOCOL_UDP and source_ip and ip.src_ip == source_ip:
            # This is a UDP packet from source but we couldn't parse UDP header
            # It's likely a fragment - check if it has same ID as an accepted packet
            if ip.identification in accepted_ids or ip.is_fragment():
                outgoing.append(packet)
        
        # Outgoing ICMP Echo requests (Windows traceroute)
        if isinstance(transport, ICMPData):
            if transport.type == ICMP_ECHO_REQUEST:
                outgoing.append(packet)
            # Incoming ICMP responses
            elif transport.type in [ICMP_TIME_EXCEEDED, ICMP_DEST_UNREACHABLE, ICMP_ECHO_REPLY]:
                icmp_responses.append(packet)
    
    return outgoing, icmp_responses


# ============================================================================
# MAIN ANALYSIS FUNCTIONS
# ============================================================================

def extract_ip_addresses(outgoing, responses):
    """
    Extract source, ultimate destination, and intermediate destination IPs
    Returns: (source_ip, ultimate_dest_ip, intermediate_routers_ordered)
    """
    source_ip = None
    ultimate_dest_ip = None
    seen = set()
    
    # Get source and ultimate dest IP from first outgoing packet
    if outgoing:
        source_ip = outgoing[0].ip_header.src_ip
        ultimate_dest_ip = outgoing[0].ip_header.dst_ip
    
    router_info = []
    
    # Extract intermediate routers from ICMP Time Exceeded messages
    for response in responses:
        icmp = response.transport_data
        
        if isinstance(icmp, ICMPData) and icmp.type == ICMP_TIME_EXCEEDED:
            router_ip = response.ip_header.src_ip
            timestamp = response.timestamp
            
            # Get the TTL from the embedded original packet
            # This embedded TTL is AFTER decrement by the router
            ttl_sent = None
            if icmp.embedded_ip:
                # The embedded TTL has been decremented, but we can still use it
                # Or better: find the closest outgoing packet by timestamp
                embedded_id = icmp.embedded_ip.identification
                
                # Find the outgoing packet with this ID that was sent BEFORE this response
                best_match = None
                for out_pkt in outgoing:
                    if (out_pkt.ip_header.identification == embedded_id and 
                        out_pkt.timestamp < timestamp):
                        # Take the first match (closest in time before response)
                        if best_match is None or out_pkt.timestamp > best_match.timestamp:
                            best_match = out_pkt
                
                if best_match:
                    ttl_sent = best_match.ip_header.ttl
            
            if router_ip not in seen: 
                seen.add(router_ip)
                router_info.append((router_ip, ttl_sent, timestamp))
    
    # Sort by TTL sent (original), then timestamp
    router_info.sort(key=lambda x: (x[1] if x[1] is not None else 999, x[2]))
    
    # Convert to (router_ip, hop_number, ttl) format
    intermediate_routers = [(ip, i+1, ttl) for i, (ip, ttl, ts) in enumerate(router_info)]
    
    return source_ip, ultimate_dest_ip, intermediate_routers


def print_ip_addresses(source_ip, ultimate_dest_ip, intermediate_routers):
    """
    Print IP addresses in required format
    """
    print(f"The IP address of the source node: {source_ip}")
    print(f"The IP address of ultimate destination node: {ultimate_dest_ip}")
    print(f"The IP addresses of the intermediate destination nodes:")
    
    for i, (router_ip, hop, ttl) in enumerate(intermediate_routers, 1):
        # Print with comma except for last router
        if i < len(intermediate_routers):
            print(f"router {i}: {router_ip} (TTL={ttl}),")
        else:
            print(f"router {i}: {router_ip} (TTL={ttl}).")
    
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
    
    print(f"\nDEBUG: Analyzing {len(outgoing)} outgoing packets for fragmentation")
    
    for packet in outgoing:
        ip = packet.ip_header
        # Group all packets by IP ID
        datagrams[ip.identification].append(packet)
        
        # Debug: show fragment details
        mf_flag = ip.flags & 1
        if ip.is_fragment():
            print(f"  FRAGMENT: ID={ip.identification}, offset={ip.fragment_offset}, MF={mf_flag}")
    
    print(f"\nDEBUG: Found {len(datagrams)} unique datagram IDs")
    
    # Check which IDs have multiple packets
    for datagram_id, packets in datagrams.items():
        if len(packets) > 1:
            print(f"DEBUG: Datagram ID {datagram_id} has {len(packets)} packets")
    
    # Analyze each fragmented datagram
    frag_info = {}
    
    for datagram_id, packets in datagrams.items():
        # Check if any packet in this group is a fragment
        is_fragmented = any(p.ip_header.is_fragment() for p in packets)
        
        if is_fragmented:
            # Count fragments for THIS datagram
            frag_count = len(packets)
            
            print(f"DEBUG: Datagram ID {datagram_id} is fragmented with {frag_count} fragments")
            
            # Find last fragment (MF=0 and offset!=0)
            last_offset = 0
            for packet in packets:
                print(f"  Checking packet: offset={packet.ip_header.fragment_offset}, MF={packet.ip_header.flags & 1}, is_last={packet.ip_header.is_last_fragment()}")
                if packet.ip_header.is_last_fragment():
                    last_offset = packet.ip_header.fragment_offset
                    print(f"  Found last fragment with offset: {last_offset}")
                    break
            
            frag_info[datagram_id] = {
                'count': frag_count,
                'last_offset': last_offset
            }
    
    print(f"DEBUG: Total fragmented datagrams: {len(frag_info)}\n")
    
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
                rtt = (response_time - outgoing_packet.timestamp) * 1000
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
    for router_ip, hop, ttl in intermediate_routers:
        if router_ip in rtt_data:
            avg, std_dev = calculate_statistics(rtt_data[router_ip])
            print(f"The avg RTT between {source_ip} and {router_ip} is: {avg:.0f} ms, the s.d. is: {std_dev:.0f} ms")
        else:
            print(f"The avg RTT between {source_ip} and {router_ip} is: 0 ms, the s.d. is: 0 ms")
    
    # Print RTT for ultimate destination
    if ultimate_dest_ip in rtt_data:
        avg, std_dev = calculate_statistics(rtt_data[ultimate_dest_ip])
        print(f"The avg RTT between {source_ip} and {ultimate_dest_ip} is: {avg:.0f} ms, the s.d. is: {std_dev:.0f} ms")
    else:
        print(f"The avg RTT between {source_ip} and {ultimate_dest_ip} is: 0 ms, the s.d. is: 0 ms")
    
    print()


def main():
    """Main entry point"""
    if len(sys.argv) != 2:
        print("Usage: python traceroute_analyzer.py <pcap_file>")
        sys.exit(1)
    
    filename = sys.argv[1]
    
    # Read and parse PCAP file
    packets = read_pcap_file(filename)
    
    # Classify packets
    outgoing, responses = classify_packets(packets)
    
    # Extract and print IP addresses
    source_ip, ultimate_dest_ip, intermediate_routers = extract_ip_addresses(outgoing, responses)
    print_ip_addresses(source_ip, ultimate_dest_ip, intermediate_routers)
    
    # Extract and print protocol values
    all_packets = outgoing + responses
    protocols = extract_protocol_values(all_packets)
    print_protocol_values(protocols)
    
    # Analyze and print fragmentation
    frag_info = analyze_fragmentation(outgoing)
    print_fragmentation_info(frag_info)
    
    # Calculate and print RTT statistics
    rtt_data = match_packets_and_calculate_rtt(outgoing, responses)
    print_rtt_statistics(source_ip, intermediate_routers, ultimate_dest_ip, rtt_data)


if __name__ == "__main__":
    main()