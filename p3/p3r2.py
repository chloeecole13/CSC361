#!/usr/bin/env python3
"""
CSc 361: Assignment 3 - Requirement 2 (R2)
Multi-file Traceroute Analysis

Analyzes multiple traceroute files to compare routes and RTTs.

Usage: python3 r2_analyzer.py <trace_files>
Example: python3 r2_analyzer.py group1-trace*.pcap
"""

import sys
import glob
from collections import defaultdict
from traceroute_analyzer import (
    read_pcap_file, 
    classify_packets, 
    extract_ip_addresses,
    match_packets_and_calculate_rtt,
    calculate_statistics
)


def count_probes_per_ttl(outgoing):
    """
    Count how many probes were sent for each TTL value
    Returns: dict of {ttl: count}
    """
    ttl_counts = defaultdict(int)
    
    for packet in outgoing:
        ttl = packet.ip_header.ttl
        ttl_counts[ttl] += 1
    
    return dict(sorted(ttl_counts.items()))


def analyze_single_trace(filename):
    """
    Analyze a single trace file and extract key information
    Returns: dict with routers, rtts, probes_per_ttl
    """
    print(f"  Analyzing {filename}...")
    
    # Parse file
    packets = read_pcap_file(filename)
    outgoing, responses = classify_packets(packets)
    
    # Extract router information
    source_ip, ultimate_dest_ip, intermediate_routers = extract_ip_addresses(outgoing, responses)
    
    # Calculate RTTs
    rtt_data = match_packets_and_calculate_rtt(outgoing, responses)
    
    # Count probes per TTL
    probes_per_ttl = count_probes_per_ttl(outgoing)
    
    # Build router list (just IPs in order)
    router_list = [ip for ip, hop in intermediate_routers]
    
    # Calculate average RTT for each router
    router_rtts = {}
    for router_ip, hop in intermediate_routers:
        if router_ip in rtt_data:
            avg_rtt, std_dev = calculate_statistics(rtt_data[router_ip])
            router_rtts[router_ip] = avg_rtt
        else:
            router_rtts[router_ip] = 0.0
    
    return {
        'filename': filename,
        'source_ip': source_ip,
        'ultimate_dest_ip': ultimate_dest_ip,
        'router_list': router_list,
        'router_rtts': router_rtts,
        'probes_per_ttl': probes_per_ttl,
        'intermediate_routers': intermediate_routers
    }


def determine_probes_per_hop(probes_per_ttl):
    """
    Determine the number of probes per TTL (usually consistent)
    Returns: most common probe count
    """
    if not probes_per_ttl:
        return 0
    
    # Count frequency of each probe count
    counts = defaultdict(int)
    for ttl, count in probes_per_ttl.items():
        counts[count] += 1
    
    # Return most common count
    return max(counts.items(), key=lambda x: x[1])[0] if counts else 0


def compare_routes(traces):
    """
    Compare router sequences across multiple traces
    Returns: (are_same, differences)
    """
    if not traces:
        return True, []
    
    # Get first trace's router list as reference
    reference_routers = traces[0]['router_list']
    
    differences = []
    all_same = True
    
    for i, trace in enumerate(traces[1:], start=2):
        if trace['router_list'] != reference_routers:
            all_same = False
            differences.append({
                'trace_num': i,
                'filename': trace['filename'],
                'routers': trace['router_list']
            })
    
    return all_same, differences


def print_probes_per_ttl(traces):
    """
    Print the number of probes per TTL for each trace file
    """
    print("=" * 80)
    print("PROBES PER TTL")
    print("=" * 80)
    
    for i, trace in enumerate(traces, 1):
        probes = determine_probes_per_hop(trace['probes_per_ttl'])
        print(f"Trace {i} ({trace['filename']}): {probes} probes per TTL")
    
    print()


def print_route_comparison(traces):
    """
    Print whether routes are the same or different
    """
    print("=" * 80)
    print("ROUTE COMPARISON")
    print("=" * 80)
    
    are_same, differences = compare_routes(traces)
    
    if are_same:
        print("✓ The sequence of intermediate routers is THE SAME in all trace files.")
        print()
        print("Router sequence:")
        for i, router_ip in enumerate(traces[0]['router_list'], 1):
            print(f"  Hop {i}: {router_ip}")
    else:
        print("✗ The sequence of intermediate routers is DIFFERENT in the trace files.")
        print()
        print("Reference (Trace 1):")
        for i, router_ip in enumerate(traces[0]['router_list'], 1):
            print(f"  Hop {i}: {router_ip}")
        
        print("\nDifferences:")
        for diff in differences:
            print(f"\nTrace {diff['trace_num']} ({diff['filename']}):")
            for i, router_ip in enumerate(diff['routers'], 1):
                print(f"  Hop {i}: {router_ip}")
        
        print("\nExplanation:")
        print("The differences in router sequences are likely due to load balancing.")
        print("When multiple paths exist between source and destination, routers may")
        print("distribute traffic across different links to balance network load.")
        print("This is common in large networks with redundant paths.")
    
    print()


def print_rtt_comparison_table(traces):
    """
    Print RTT comparison table for routes with same sequence
    """
    are_same, _ = compare_routes(traces)
    
    if not are_same:
        print("(RTT comparison table not applicable - routes differ)")
        print()
        return
    
    print("=" * 80)
    print("RTT COMPARISON TABLE")
    print("=" * 80)
    
    # Get the common router list
    router_list = traces[0]['router_list']
    max_hops = len(router_list)
    
    # Build table header
    header = "TTL"
    for i in range(len(traces)):
        header += f" | Trace {i+1} (ms)"
    print(header)
    print("-" * len(header))
    
    # Print RTT for each hop
    for hop in range(1, max_hops + 1):
        if hop - 1 < len(router_list):
            router_ip = router_list[hop - 1]
            row = f"{hop:3d}"
            
            for trace in traces:
                if router_ip in trace['router_rtts']:
                    rtt = trace['router_rtts'][router_ip]
                    row += f" | {rtt:12.1f}"
                else:
                    row += f" | {'N/A':>12}"
            
            print(row)
    
    print()
    print("Analysis:")
    print("The hop with maximum delay can be identified by comparing average RTT values")
    print("across all traces. Look for the row with consistently high values.")
    print()
    
    # Calculate which hop has highest average RTT
    max_avg_rtt = 0
    max_hop = 0
    
    for hop in range(1, max_hops + 1):
        if hop - 1 < len(router_list):
            router_ip = router_list[hop - 1]
            
            # Calculate average across all traces
            rtts = [trace['router_rtts'].get(router_ip, 0) for trace in traces]
            avg = sum(rtts) / len(rtts) if rtts else 0
            
            if avg > max_avg_rtt:
                max_avg_rtt = avg
                max_hop = hop
    
    if max_hop > 0:
        print(f"Hop {max_hop} (router {router_list[max_hop-1]}) likely incurs maximum delay")
        print(f"with an average RTT of {max_avg_rtt:.1f} ms across all traces.")
    
    print()


def main():
    """Main entry point for R2 analysis"""
    if len(sys.argv) < 2:
        print("Usage: python3 r2_analyzer.py <trace_files>")
        print("Example: python3 r2_analyzer.py group1-trace*.pcap")
        sys.exit(1)
    
    # Get list of files (handle wildcards)
    files = []
    for arg in sys.argv[1:]:
        if '*' in arg:
            files.extend(glob.glob(arg))
        else:
            files.append(arg)
    
    files = sorted(files)
    
    if len(files) < 2:
        print(f"Error: Need at least 2 trace files, got {len(files)}")
        sys.exit(1)
    
    print(f"\nAnalyzing {len(files)} trace files...")
    print()
    
    # Analyze each trace file
    traces = []
    for filename in files:
        try:
            trace_data = analyze_single_trace(filename)
            traces.append(trace_data)
        except Exception as e:
            print(f"Error analyzing {filename}: {e}")
            continue
    
    if not traces:
        print("Error: No traces successfully analyzed")
        sys.exit(1)
    
    print(f"\nSuccessfully analyzed {len(traces)} trace files.")
    print()
    
    # Print analyses
    print_probes_per_ttl(traces)
    print_route_comparison(traces)
    print_rtt_comparison_table(traces)


if __name__ == "__main__":
    main()