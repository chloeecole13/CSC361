import struct
import sys

class GlobalHeader:
    def __init__(self):
        self.magic_number = None
        self.version_major = None
        self.version_minor = None
        self.thiszone = None
        self.sigfigs = None
        self.snaplen = None
        self.network = None
        self.endianness = None

    def parse(self, data):
        # magic = struct.unpack('I', data[0:4])[0]
        
        # if magic == 0xa1b2c3d4:
        #     # Big-endian (network byte order)
        #     unpacked = struct.unpack('>IHHiIII', data)
        #     self.endianness = 'big'
        # elif magic == 0xd4c3b2a1:
        #     # Little-endian
        #     unpacked = struct.unpack('<IHHiIII', data)
        #     self.endianness = 'little'
        # else:
        #     raise ValueError("Invalid magic number - not valid .cap file")
        
        # self.magic_number = unpacked[0]
        # self.version_major = unpacked[1]
        # self.version_minor = unpacked[2]
        # self.thiszone = unpacked[3]
        # self.sigfigs = unpacked[4]
        # self.snaplen = unpacked[5]
        # self.network = unpacked[6]
        unpacked = struct.unpack('IHHiIII', data)
        self.magic_number = unpacked[0]
        if self.magic_number == 0xa1b2c3d4:
            self.endianness = 'big'
            self.version_major = unpacked[1]
            self.version_minor = unpacked[2]
            self.thiszone = unpacked[3]
            self.sigfigs = unpacked[4]
            self.snaplen = unpacked[5]
            self.network = unpacked[6]
        else:
            raise ValueError("Invalid magic number - not valid .cap file")
    
class PacketHeader:
    def __init__(self, endianness):
        self.ts_sec = None
        self.ts_usec = None
        self.incl_len = None
        self.orig_len = None
        self.endianness = endianness

    def parse(self, data):
        unpacked = struct.unpack('IIII', data)
        # if self.endianness == 'big':
        #     fmt = '>IIII'
        # else:
        #     fmt = '<IIII'

        # unpacked = struct.unpack(fmt, data)
        self.ts_sec = unpacked[0]
        self.ts_usec = unpacked[1]
        self.incl_len = unpacked[2]
        self.orig_len = unpacked[3]

    def get_timestamp(self):
        return self.ts_sec + (self.ts_usec / 1000000.0)
    
class IP_Header:
    def __init__(self):
        self.src_ip = None
        self.dst_ip = None
        self.ip_header_len = None
        self.total_len = None
        self.protocol = None

    def parse(self, data):
        # First byte contains version (4 bits) and IHL (4 bits)
        version_ihl = struct.unpack('B', data[0:1])[0]
        ihl = version_ihl & 0x0F 
        self.ip_header_len = ihl * 4 
        
        self.total_len = struct.unpack('!H', data[2:4])[0]
        
        self.protocol = struct.unpack('B', data[9:10])[0]
        
        # Parse source and destination IP (bytes 12-16 and 16-20)
        src_addr = struct.unpack('BBBB', data[12:16])
        dst_addr = struct.unpack('BBBB', data[16:20])
        
        self.src_ip = f"{src_addr[0]}.{src_addr[1]}.{src_addr[2]}.{src_addr[3]}"
        self.dst_ip = f"{dst_addr[0]}.{dst_addr[1]}.{dst_addr[2]}.{dst_addr[3]}"

    
class TCP_Header:
    def __init__(self):
        self.src_port = None
        self.dst_port = None
        self.seq_num = None
        self.ack_num = None
        self.data_offset = None  # TCP header length in bytes
        self.flags = {}
        self.window_size = None
        self.checksum = None
        self.urgent_pointer = None
    
    def parse(self, data):
        """Parse TCP header from data"""
        # Unpack the first 20 bytes of TCP header
        unpacked = struct.unpack('!HHIIBBHHH', data[0:20])
        
        self.src_port = unpacked[0]
        self.dst_port = unpacked[1]
        self.seq_num = unpacked[2]
        self.ack_num = unpacked[3]
        
        # Data offset is in the upper 4 bits of byte 12
        data_offset_byte = unpacked[4]
        self.data_offset = (data_offset_byte >> 4) * 4  # In bytes
        
        # Flags are in byte 13
        flags_byte = unpacked[5]
        self.flags = {
            'FIN': (flags_byte & 0x01) != 0,
            'SYN': (flags_byte & 0x02) != 0,
            'RST': (flags_byte & 0x04) != 0,
            'PSH': (flags_byte & 0x08) != 0,
            'ACK': (flags_byte & 0x10) != 0,
            'URG': (flags_byte & 0x20) != 0
        }
        
        self.window_size = unpacked[6]
        self.checksum = unpacked[7]
        self.urgent_pointer = unpacked[8]

class Packet:
    def __init__(self, timestamp, packet_no):
        self.timestamp = timestamp
        self.packet_no = packet_no
        self.ip = None
        self.tcp = None
        self.rtt_value = None
        self.rtt_flag = False


class TCPConnection:
    def __init__(self, src_ip, src_port, dst_ip, dst_port):
        self.src_ip = src_ip
        self.src_port = src_port
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        
        self.identity = {self.src_ip, self.dst_ip, self.src_port, self.dst_port}
        
        self.syn_count = 0
        self.fin_count = 0
        self.rst_flag = False
        
        self.start_time = None
        self.end_time = None

        self.packets = []  # Store (timestamp, flags, direction) for RTT calculation
        
        self.packets_src_to_dst = 0
        self.packets_dst_to_src = 0
        self.bytes_src_to_dst = 0
        self.bytes_dst_to_src = 0
        
        self.window_sizes = []
        
        self.first_packet_is_syn = None
        
        # Track if connection is open (data after FIN)
        self.fin_received = False
        self.last_data_packet_time = None

    def add_packet(self, timestamp, tcp_header, ip_header, payload_size, direction):
        """Add packet to this connection"""
        # Set start time on first packet
        if self.start_time is None:
            self.start_time = timestamp
            self.first_packet_is_syn = tcp_header.flags['SYN']
        
        # Update end time
        self.end_time = timestamp

        # Count flags
        if tcp_header.flags['SYN']:
            self.syn_count += 1
        if tcp_header.flags['FIN']:
            self.fin_count += 1
            self.fin_received = True
        if tcp_header.flags['RST']:
            self.rst_flag = True
        
        if direction == 'forward':
            self.packets_src_to_dst += 1
            self.bytes_src_to_dst += payload_size
        else:
            self.packets_dst_to_src += 1
            self.bytes_dst_to_src += payload_size
        
        self.window_sizes.append(tcp_header.window_size)

        if payload_size > 0:
            self.last_data_packet_time = timestamp
        
        # Store packet info for RTT calculation
        self.packets.append({
            'timestamp': timestamp,
            'flags': tcp_header.flags.copy(),
            'direction': direction,
            'seq': tcp_header.seq_num,
            'ack': tcp_header.ack_num,
            'payload_size': payload_size
        })
        
    def get_status(self):
        """Return connection status string (e.g., S1F1, S0F0, R)"""
        if self.rst_flag:
            return 'R'
        return f"S{self.syn_count}F{self.fin_count}"
    
    def is_complete(self):
        """A connection is complete if it has at least 1 SYN and 1 FIN"""
        return self.syn_count >= 1 and self.fin_count >= 1
    
    def is_open(self):
        """Connection is open if it has data after FIN"""
        # if self.rst_flag:
        #     return False
        if not self.fin_received:
            return True
        
        last_fin_time = None
        for pkt in self.packets: 
            if pkt['flags']['FIN']:
                last_fin_time = pkt['timestamp']
            
        if last_fin_time is not None:
            for pkt in self.packets:
                if pkt['payload_size'] > 0 and pkt['timestamp'] > last_fin_time:
                    return True
        return False
    
    def was_established_before_capture(self):
        """Connection was established before capture if first packet is not SYN"""
        return self.first_packet_is_syn is False
    
    def get_duration(self):
        """Return duration in seconds"""
        if self.start_time is not None and self.end_time is not None:
            return self.end_time - self.start_time
        return 0.0
    
    def calculate_rtt(self):
        """Calculate RTT from first SYN/SYN+ACK pair"""
        rtt_values = []
    
        # SYN/SYN-ACK
        syn_pkt = None
        for pkt in self.packets:
            if pkt['flags']['SYN'] and not pkt['flags']['ACK'] and pkt['direction'] == 'forward':
                syn_pkt = pkt
                break
        
        if syn_pkt:
            for pkt in self.packets:
                if pkt['flags']['SYN'] and pkt['flags']['ACK'] and pkt['direction'] == 'reverse':
                    rtt_values.append(pkt['timestamp'] - syn_pkt['timestamp'])
                    break
        
        # Data packet to ACK (for connections without SYN)
        for i, pkt in enumerate(self.packets):
            if pkt['payload_size'] > 0 and pkt['direction'] == 'forward' and not pkt['flags']['SYN']:
                expected_ack = pkt['seq'] + pkt['payload_size']
                for j in range(i + 1, min(i + 20, len(self.packets))):  # Look ahead max 20 packets
                    ack_pkt = self.packets[j]
                    if (ack_pkt['direction'] == 'reverse' and 
                        ack_pkt['flags']['ACK'] and 
                        ack_pkt['ack'] == expected_ack):
                        rtt_values.append(ack_pkt['timestamp'] - pkt['timestamp'])
                        break
                if rtt_values:  # Found one, use it
                    break
        
        return rtt_values[0] if rtt_values else None
    
    def get_min_window_size(self):
        """Get minimum window size from both directions"""
        return min(self.window_sizes) if self.window_sizes else 0
    
    def get_mean_window_size(self):
        """Get mean window size from both directions"""
        return sum(self.window_sizes) / len(self.window_sizes) if self.window_sizes else 0
    
    def get_max_window_size(self):
        """Get maximum window size from both directions"""
        return max(self.window_sizes) if self.window_sizes else 0

def read_cap_file(filename):
    """Read capture file into a dict of connections"""
    connections = {}

    with open(filename, 'rb') as f:
        global_header_data = f.read(24)
        global_header = GlobalHeader()
        global_header.parse(global_header_data)

        first_timestamp = None 

        while True:
            packet_header_data = f.read(16)
            if len(packet_header_data) < 16:
                break

            packet_header = PacketHeader(global_header.endianness)
            packet_header.parse(packet_header_data)

            packet_data = f.read(packet_header.incl_len)
            if len(packet_data) < packet_header.incl_len:
                break

            ethernet_header_len = 14
            ip_data = packet_data[ethernet_header_len:]
            ip_header = IP_Header()
            ip_header.parse(ip_data)

            if ip_header.protocol == 6:
                tcp_data = ip_data[ip_header.ip_header_len:]
                tcp_header = TCP_Header()
                tcp_header.parse(tcp_data)

                payload_size = ip_header.total_len - ip_header.ip_header_len - tcp_header.data_offset

                tuple_forward = (ip_header.src_ip, tcp_header.src_port,
                                 ip_header.dst_ip, tcp_header.dst_port)
                tuple_reverse = (ip_header.dst_ip, tcp_header.dst_port,
                                 ip_header.src_ip, tcp_header.src_port)

                if tuple_forward in connections:
                    conn = connections[tuple_forward]
                    direction = 'forward'
                elif tuple_reverse in connections:
                    conn = connections[tuple_reverse]
                    direction = 'reverse'
                else:
                    conn = TCPConnection(ip_header.src_ip, tcp_header.src_port,
                                         ip_header.dst_ip, tcp_header.dst_port)
                    connections[tuple_forward] = conn
                    direction = 'forward'

                timestamp = packet_header.get_timestamp()

                if first_timestamp is None:
                    first_timestamp = timestamp
                timestamp -= first_timestamp

                conn.add_packet(timestamp, tcp_header, ip_header, payload_size, direction)

    return connections

    
def calculate_statistics(connections):
    """Calculate overall statistics from all connections"""
    stats = {
        'total_connections': len(connections),
        'complete_connections': 0,
        'reset_connections': 0,
        'open_connections': 0,
        'established_before_capture': 0,
        'durations': [],
        'rtts': [],
        'packet_counts': [],
        'window_sizes': []
    }
    
    for conn in connections.values():
        # Count complete connections
        if conn.is_complete():
            stats['complete_connections'] += 1
            stats['durations'].append(conn.get_duration())
            
            rtt = conn.calculate_rtt()
            if rtt is not None:
                stats['rtts'].append(rtt)
            
            total_packets = conn.packets_src_to_dst + conn.packets_dst_to_src
            stats['packet_counts'].append(total_packets)
            
            # Window sizes
            stats['window_sizes'].extend(conn.window_sizes)
        
        # Count resets
        if conn.rst_flag:
            stats['reset_connections'] += 1
        
        # Count open connections
        if conn.is_open():
            stats['open_connections'] += 1
        
        # Count connections established before capture
        if conn.was_established_before_capture():
            stats['established_before_capture'] += 1
    
    return stats

def print_results(connections, stats):
    """Print results in the required format"""
    print(f"A) Total number of connections: {stats['total_connections']}")
    print()
    print("B) Connections' details:")
    print()
    
    # Print each connection
    for i, conn in enumerate(connections.values(), 1):
        print(f"Connection {i}:")
        print(f"Source Address: {conn.src_ip}")
        print(f"Destination address: {conn.dst_ip}")
        print(f"Source Port: {conn.src_port}")
        print(f"Destination Port: {conn.dst_port}")
        print(f"Status: {conn.get_status()}")
        
        # If complete, print additional details
        if conn.is_complete():
            print(f"Start time: {conn.start_time:.6f} seconds")
            print(f"End Time: {conn.end_time:.6f} seconds")
            print(f"Duration: {conn.get_duration():.6f} seconds")
            print(f"Number of packets sent from Source to Destination: {conn.packets_src_to_dst}")
            print(f"Number of packets sent from Destination to Source: {conn.packets_dst_to_src}")
            print(f"Total number of packets: {conn.packets_src_to_dst + conn.packets_dst_to_src}")
            print(f"Number of data bytes sent from Source to Destination: {conn.bytes_src_to_dst}")
            print(f"Number of data bytes sent from Destination to Source: {conn.bytes_dst_to_src}")
            print(f"Total number of data bytes: {conn.bytes_src_to_dst + conn.bytes_dst_to_src}")
        
        print("END")
        print()
    
    # Print general statistics
    print("C) General")
    print(f"Total number of complete TCP connections: {stats['complete_connections']}")
    print(f"Number of reset TCP connections: {stats['reset_connections']}")
    print(f"Number of TCP connections that were still open when the trace capture ended: {stats['open_connections']}")
    print(f"The number of TCP connections established before the capture started: {stats['established_before_capture']}")
    print()
    
    # Print complete connection statistics
    print("D) Complete TCP connections:")
    if stats['durations']:
        print(f"Minimum time duration: {min(stats['durations']):.6f} seconds")
        print(f"Mean time duration: {sum(stats['durations'])/len(stats['durations']):.6f} seconds")
        print(f"Maximum time duration: {max(stats['durations']):.6f} seconds\n")
    
    if stats['rtts']:
        print(f"Minimum RTT value: {min(stats['rtts']):.6f} seconds")
        print(f"Mean RTT value: {sum(stats['rtts'])/len(stats['rtts']):.6f} seconds")
        print(f"Maximum RTT value: {max(stats['rtts']):.6f} seconds\n")
    
    if stats['packet_counts']:
        print(f"Minimum number of packets including both send/received: {min(stats['packet_counts'])}")
        print(f"Mean number of packets including both send/received: {sum(stats['packet_counts'])/len(stats['packet_counts']):.6f}")
        print(f"Maximum number of packets including both send/received: {max(stats['packet_counts'])}\n")
    
    if stats['window_sizes']:
        print(f"Minimum receive window size including both send/received: {min(stats['window_sizes'])} bytes")
        print(f"Mean receive window size including both send/received: {sum(stats['window_sizes'])/len(stats['window_sizes']):.6f} bytes")
        print(f"Maximum receive window size including both send/received: {max(stats['window_sizes'])} bytes")

def main():
    """Main function"""
    if len(sys.argv) != 2:
        print("Usage: python3 tcp_analyzer.py <capture_file>")
        sys.exit(1)
    
    filename = sys.argv[1]
    
    try:
        # Read and parse the cap file
        connections = read_cap_file(filename)
        
        # Calculate statistics
        stats = calculate_statistics(connections)
        
        # Print results
        print_results(connections, stats)
        
    except FileNotFoundError:
        print(f"Error: File '{filename}' not found")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()

