import subprocess
import time
import sys
import dpkt
from helpers import is_dns_query,DNSPacket

# # process a pcap file, extract DNS queries (UDP port 53),
# # and send them to the custom DNS server with an added custom header.
def resolve_dns_queries(pcap_path):
    print(f"Starting DNS resolution for {pcap_path}...")
    latencies = []
    success_count = 0
    fail_count = 0
    failed = []
    total_start_time = time.time()
    with open(pcap_path, "rb") as f:
        pcap = dpkt.pcap.Reader(f)
        for ts, buf in pcap:
            # Parse Ethernet frame
            try:
                eth = dpkt.ethernet.Ethernet(buf)  # LAYER 2
            except Exception:
                continue
            ip = eth.data  # LAYER 3

            # skip non-IPv4 packets
            if not isinstance(ip, dpkt.ip.IP):
                continue
            udp = ip.data  # LAYER 4
            if not isinstance(udp, dpkt.udp.UDP):
                continue
            # only process DNS queries (port 53)
            if udp.dport != 53:
                continue

            # check if the packet is DNS packet
            if is_dns_query(udp.data):
                try:
                    start_time = time.time()
                    domain = DNSPacket(udp.data).get_domain()
                    subprocess.run(
                        ['nslookup', domain], 
                        check=True, 
                        capture_output=True,
                        timeout=5
                    )
                    end_time = time.time()
                    latency = (end_time - start_time) * 1000 # in milliseconds
                    latencies.append(latency)
                    success_count += 1
                    # pritnig diabled to not affect the toal time count
                    print(f"Success: {domain}\r",end='')
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    fail_count += 1
                    print(f"Failed: {domain}\r",end='')
                    failed.append(domain)
    
    print()
    print(failed)
    total_end_time = time.time()
    total_duration = total_end_time - total_start_time

    return latencies, success_count, fail_count, total_duration

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 part_B.py <path_to_pcap_file>")
        sys.exit(1)
        
    pcap_path = sys.argv[1]
    latencies, successes, failures, total_time = resolve_dns_queries(pcap_path)
    
    avg_latency = sum(latencies)/len(latencies) if latencies else 0
    throughput = successes / total_time if total_time > 0 else 0

    print("\n" + "="*30)
    print("      DNS Performance Results")
    print("="*30)
    print(f"Successfully Resolved: {successes}")
    print(f"Failed Resolutions:    {failures}")
    print(f"Average Lookup Latency:  {avg_latency:.3f} ms")
    print(f"Average Throughput:      {throughput:.3f} queries/sec")
    print("="*30)

if __name__ == "__main__":
    main()