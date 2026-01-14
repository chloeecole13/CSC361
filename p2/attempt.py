import struct
import sys

class Connection:
    def __init__(self, src_ip, dst_ip, src_port, dst_port):
        self.identity = {'src_ip':src_ip, 'dst_port':dst_ip, 'src_port':src_port, 'dst_port':dst_port}  # {src_ip, dst_ip, src_port, dst_port}
        self.packet_list = []
        self.FIN_Packet = []
        self.SYN_Packet = []
        self.RST_Packet = []
        self.complete_connection = False
        self.packets_client = []
        self.packets_server = []

class Packet:
    def __init__(self):
        # pcap_hd_info = None
        self.IP_header = None
        self.TCP_header = None
        self.timestamp = 0
        self.packet_No = 0
        self.RTT_value = 0
        self.RTT_flag = False
        self.buffer = None

    def timestamp_set(self, buffer1, buffer2, orig_time):
        # buffer1: the bytes object for ts_sec 
        # buffer2: the bytes object for ts_usec 
        # orig_time: the start time of the first packet
        ts_sec = struct.unpack('I', buffer1)[0]
        ts_usec = struct.unpack('I', buffer2)[0]
        self.timestamp = ts_sec + (ts_usec / 1000000.0) - orig_time

    def packet_No_set(self, number):
        # set packet number
        self.packet_No = number

    def get_RTT_value(self, p):
        # calculate RTT value, where p is another packet. You need to find a pair 
        # of packets (data/ack) to calculate RTT
        if (self.TCP_header and p.TCP_header and 
            self.TCP_header.seq_num + len(self.buffer) == p.TCP_header.ack_num):
            self.RTT_value = p.timestamp - self.timestamp
            self.RTT_flag = True
            return self.RTT_value
        return None
    
class TCP_Header:
    def __init__(self):
        self.src_port = 0
        self.dst_port = 0
        self.seq_num = 0
        self.ack_num = 0
        self.data_offset = 0
        self.flags = {}
        self.window_size = 0
        self.checksum = 0
        self.ugp = 0

    def get_src_port(self, buffer):
        # get the source port number
        # buffer is the bytes object of the source port number in tcp header (2 bytes)
        self.src_port = struct.unpack('!H', buffer)[0]
        return self.src_port

    def get_dst_port(self, buffer):
        # similar to the above method
        self.dst_port = struct.unpack('!H', buffer)[0]
        return self.dst_port
    
    def get_seq_num(self, buffer):
        # get the sequence number
        # buffer here is the bytes object of the seq number (4 bytes)
        self.seq_num = struct.unpack('!I', buffer)[0]
        return self.seq_num

    def get_ack_num(self, buffer):
        # get the acknowledgment number
        # buffer is the bytes object of the ack number (4 bytes)
        self.ack_num = struct.unpack('!I', buffer)[0]
        return self.ack_num
    
    def get_flags(self, buffer):
        # get flags such as SYN, RST, ACK
        # buffer is the bytes object for the 1 byte flag field
        flags_byte = struct.unpack('B', buffer)[0]
        self.flags = {
            'FIN': (flags_byte & 0x01) != 0,
            'SYN': (flags_byte & 0x02) != 0,
            'RST': (flags_byte & 0x04) != 0,
            'PSH': (flags_byte & 0x08) != 0,
            'ACK': (flags_byte & 0x10) != 0,
            'URG': (flags_byte & 0x20) != 0,
            'ECE': (flags_byte & 0x40) != 0,
            'CWR': (flags_byte & 0x80) != 0
        }
        return self.flags
    
    def get_window_size(self, buffer1, buffer2):
        # set window size
        # buffer1 + buffer2 is the 2-byte window size field in TCP header
        window_bytes = buffer1 + buffer2
        self.window_size = struct.unpack('!H', window_bytes)[0]
        return self.window_size

    def get_data_offset(self, buffer):
        # get the length of the header
        # buffer is the 4-bit data offset field
        data_offset_byte = struct.unpack('B', buffer)[0]
        self.data_offset = (data_offset_byte >> 4) * 4  # Convert from 32-bit words to bytes
        return self.data_offset

    def relative_seq_num(self, orig_num):
        # calculate the relative seq_num
        # orig_num is the first packet in the trace
        return self.seq_num - orig_num

    def relative_ack_num(self, orig_num):
        # similar to the above method
        return self.ack_num - orig_num

class IP_Header:
    def __init__(self):
        self.src_ip = None  # <type 'str'>
        self.dst_ip = None  # <type 'str'>
        self.ip_header_len = None  # <type 'int'>
        self.total_len = None  # <type 'int'>

    def ip_set(self, src_ip, dst_ip):
        self.src_ip = src_ip
        self.dst_ip = dst_ip

    def header_len_set(self, length):
        self.ip_header_len = length

    def total_len_set(self, length):
        self.total_len = length

    def get_IP(self, buffer1, buffer2):
        # buffer1 and buffer2 are bytes objects for src and dst fields in IP header
        src_addr = struct.unpack('BBBB', buffer1)
        dst_addr = struct.unpack('BBBB', buffer2)
        s_ip = f"{src_addr[0]}.{src_addr[1]}.{src_addr[2]}.{src_addr[3]}"
        d_ip = f"{dst_addr[0]}.{dst_addr[1]}.{dst_addr[2]}.{dst_addr[3]}"
        self.ip_set(s_ip, d_ip)

    def get_header_len(self, value):
        # value is the bytes object for the IHL field
        version_ihl = struct.unpack('B', value)[0]
        ihl = version_ihl & 0x0F  # Lower 4 bits for IHL
        header_len = ihl * 4  # Convert from 32-bit words to bytes
        self.header_len_set(header_len)
        return header_len
    
    def get_total_len(self, buffer):
        # buffer is the two-byte total length field in IP header
        total_len = struct.unpack('!H', buffer)[0]
        self.total_len_set(total_len)
        return total_len

class GlobalHeader:
    def __init__(self):
        self.magic_number = None
        self.version_major = None
        self.version_minor = None
        self.thiszone = None
        self.sigfigs = None
        self.snaplen = None
        self.network = None
        self.endianness = '!'  # Default to big-endian

    def parse(self, data):
        unpacked = struct.unpack('IHHiIII', data)
        self.magic_number = unpacked[0]
        if self.magic_number == 0xa1b2c3d4:
            self.endianness = '!'
            self.version_major = unpacked[1]
            self.version_minor = unpacked[2]
            self.thiszone = unpacked[3]
            self.sigfigs = unpacked[4]
            self.snaplen = unpacked[5]
            self.network = unpacked[6]
        elif self.magic_number == 0xd4c3b2a1:
            self.endianness = '<'
            self.version_major = unpacked[6]
            self.version_minor = unpacked[5]
            self.thiszone = unpacked[4]
            self.sigfigs = unpacked[3]
            self.snaplen = unpacked[2]
            self.network = unpacked[1]
        else:
            raise ValueError("Invalid magic number - not valid .cap file")
    

class PacketHeader:
    def __init__(self, endianness='!'):
        self.ts_sec = None
        self.ts_usec = None
        self.incl_len = None
        self.orig_len = None
        self.endianness = endianness

    def parse(self, data):
        unpacked = struct.unpack('IIII', data)
        if self.endianness == '!':
            self.ts_sec = unpacked[0]
            self.ts_usec = unpacked[1]
            self.incl_len = unpacked[2]
            self.orig_len = unpacked[3]
        else:
            self.ts_sec = unpacked[3]
            self.ts_usec = unpacked[2]
            self.incl_len = unpacked[1]
            self.orig_len = unpacked[0]


class TCPAnalyzer:
    def __init__(self):
        self.connections = {}
        self.packets = []
        self.first_timestamp = None

    def read_cap_file(self, filename):
        with open(filename, 'rb') as f:
            # Read global header
            global_header_data = f.read(24)
            global_header = GlobalHeader()
            global_header.parse(global_header_data)

            packet_count = 0
            
            while True:
                # Read packet header
                packet_header_data = f.read(16)
                if len(packet_header_data) < 16:
                    break

                packet_header = PacketHeader(global_header.endianness)
                packet_header.parse(packet_header_data)

                # Read packet data
                packet_data = f.read(packet_header.incl_len)
                if len(packet_data) < packet_header.incl_len:
                    break

                packet_count += 1

                # Create Packet object as per tutorial
                packet = Packet()
                
                # Set timestamp
                ts_sec_bytes = struct.pack(global_header.endianness + 'I', packet_header.ts_sec)
                ts_usec_bytes = struct.pack(global_header.endianness + 'I', packet_header.ts_usec)
                if self.first_timestamp is None:
                    self.first_timestamp = packet_header.ts_sec + (packet_header.ts_usec / 1000000.0)
                packet.timestamp_set(ts_sec_bytes, ts_usec_bytes, self.first_timestamp)

                packet.packet_No_set(packet_count)
                packet.buffer = packet_data

                # Parse Ethernet header (14 bytes)
                if len(packet_data) < 14:
                    continue
                    
                # Check Ethernet type
                eth_type = struct.unpack('!H', packet_data[12:14])[0]
                if eth_type != 0x0800:  # Not IPv4
                    continue

                # Parse IP header
                ip_data = packet_data[14:]
                if len(ip_data) < 20:
                    continue

                ip_header = IP_Header()
                
                # Get IP header length
                ip_header.get_header_len(ip_data[0:1])

                # Get total length
                ip_header.get_total_len(ip_data[2:4])
                
                # Get source and destination IP
                ip_header.get_IP(ip_data[12:16], ip_data[16:20])
                
                packet.IP_header = ip_header

                # Check if TCP packet
                protocol = struct.unpack('B', ip_data[9:10])[0]
                if protocol == 6 and len(ip_data) >= ip_header.ip_header_len:
                    tcp_data = ip_data[ip_header.ip_header_len:]
                    if len(tcp_data) < 20:
                        continue

                    tcp_header = TCP_Header()
                    
                    # Parse TCP header fields
                    tcp_header.get_src_port(tcp_data[0:2])
                    tcp_header.get_dst_port(tcp_data[2:4])
                    tcp_header.get_seq_num(tcp_data[4:8])
                    tcp_header.get_ack_num(tcp_data[8:12])
                    tcp_header.get_data_offset(tcp_data[12:13])
                    tcp_header.get_flags(tcp_data[13:14])
                    tcp_header.get_window_size(tcp_data[14:15], tcp_data[15:16])
                    
                    packet.TCP_header = tcp_header
                    self.packets.append(packet)
                    
                    # Add to connection tracking
                    self._add_packet_to_connection(packet)

        return self.connections
    
    def _add_packet_to_connection(self, packet):
        ip = packet.IP_header
        tcp = packet.TCP_header
        
        if not ip or not tcp:
            return
            
        # Create connection identifier
        conn_id_forward = (ip.src_ip, tcp.src_port, ip.dst_ip, tcp.dst_port)
        conn_id_reverse = (ip.dst_ip, tcp.dst_port, ip.src_ip, tcp.src_port)
        
        # Find existing connection or create new one
        if conn_id_forward in self.connections:
            conn = self.connections[conn_id_forward]
            direction = 'forward'
        elif conn_id_reverse in self.connections:
            conn = self.connections[conn_id_reverse]
            direction = 'reverse'
        else:
            conn = Connection(ip.src_ip, tcp.src_port, ip.dst_ip, tcp.dst_port)
            # conn.identity = {
            #     'src_ip': ip.src_ip,
            #     'src_port': tcp.src_port,
            #     'dst_ip': ip.dst_ip,
            #     'dst_port': tcp.dst_port
            # }
            self.connections[conn_id_forward] = conn
            direction = 'forward'
        
        # Add packet to connection
        conn.packet_list.append(packet)
        
        # Track special packets
        if tcp.flags.get('FIN', False):
            conn.FIN_Packet.append(packet)
        if tcp.flags.get('SYN', False):
            conn.SYN_Packet.append(packet)
        if tcp.flags.get('RST', False):
            conn.RST_Packet.append(packet)
        
        # Track client/server packets
        if direction == 'forward':
            conn.packets_client.append(packet)
        else:
            conn.packets_server.append(packet)
        
        # Check if connection is complete
        if len(conn.SYN_Packet) >= 1 and len(conn.FIN_Packet) >= 1:
            conn.complete_connection = True

    def calculate_statistics(self):
        # Implementation of statistics calculation using the Connection objects
        stats = {
            'total_connections': len(self.connections),
            'complete_connections': 0,
            'reset_connections': 0,
            'open_connections': 0,
            'established_before_capture': 0,
            'durations': [],
            'rtts': [],
            'packet_counts': [],
            'window_sizes': []
        }
        
        for conn in self.connections.values():
            # Count complete connections
            if conn.complete_connection:
                stats['complete_connections'] += 1
                
                # Calculate duration
                if conn.packet_list:
                    start_time = min(p.timestamp for p in conn.packet_list)
                    end_time = max(p.timestamp for p in conn.packet_list)
                    stats['durations'].append(end_time - start_time)
                
                # Calculate RTT (simplified)
                if conn.SYN_Packet and len(conn.packets_server) > 0:
                    # Use first SYN and first server response for RTT estimation
                    syn_time = conn.SYN_Packet[0].timestamp
                    for pkt in conn.packets_server:
                        if pkt.TCP_header and pkt.TCP_header.flags.get('ACK', False):
                            stats['rtts'].append(pkt.timestamp - syn_time)
                            break
                
                # Packet count
                total_packets = len(conn.packets_client) + len(conn.packets_server)
                stats['packet_counts'].append(total_packets)
                
                # Window sizes
                for pkt in conn.packet_list:
                    if pkt.TCP_header:
                        stats['window_sizes'].append(pkt.TCP_header.window_size)
            
            # Count reset connections
            if conn.RST_Packet:
                stats['reset_connections'] += 1
            
            # Count open connections (simplified logic)
            if conn.FIN_Packet and not conn.complete_connection:
                stats['open_connections'] += 1
            elif not conn.FIN_Packet and not conn.RST_Packet:
                stats['open_connections'] += 1
            
            # Count connections established before capture
            if conn.packet_list and conn.packet_list[0].TCP_header:
                first_packet = conn.packet_list[0]
                if not first_packet.TCP_header.flags.get('SYN', False):
                    stats['established_before_capture'] += 1
        
        return stats

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 tcp_analyzer.py <capture_file>")
        sys.exit(1)
    
    filename = sys.argv[1]
    
    try:
        analyzer = TCPAnalyzer()
        connections = analyzer.read_cap_file(filename)
        stats = analyzer.calculate_statistics()
        
        # Print results (you would implement the detailed printing here)
        print(f"A) Total number of connections: {stats['total_connections']}")
        print(f"Complete connections: {stats['complete_connections']}")
        print(f"Reset connections: {stats['reset_connections']}")
        print(f"Open connections: {stats['open_connections']}")
        print(f"Established before capture: {stats['established_before_capture']}")
        
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()
