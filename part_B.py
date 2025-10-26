import subprocess
import time
import sys
import dpkt
from helpers import is_dns_query,DNSPacket
import json
import re

patt = re.compile(r'ANSWER\: (\d+)')

class NoRecords_sad_emoji(BaseException):
    pass

# # process a pcap file, extract DNS queries (UDP port 53),
# # and send them to the custom DNS server with an added custom header.
def resolve_dns_queries(pcap_path):
    print(f"Starting DNS resolution for {pcap_path}...")
    latencies = []
    success_count = 0
    fail_count = 0
    failed = []
    successes = []
    sum_of_pkt_sizes = 0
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
                    output = subprocess.run(
                        ['dig', domain, 'A'], 
                        check=True, 
                        capture_output=True,
                        timeout=5
                    )
                    answer_count = int(patt.findall(output.stdout.decode('utf-8'))[0])
                    if answer_count == 0:
                        raise NoRecords_sad_emoji
                    end_time = time.time()
                    latency = (end_time - start_time) * 1000 # in milliseconds
                    latencies.append(latency)
                    successes.append((domain,latency))
                    success_count += 1
                    sum_of_pkt_sizes+= len(udp.data)
                    print(f"Success: {domain}{' '*20}\r",end='')
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired, NoRecords_sad_emoji):
                    fail_count += 1
                    print(f"Failed: {domain}{' '*20}\r",end='')
                    failed.append((domain,None))
    
    print()
    # print(failed)
    
    return latencies, success_count, fail_count, sum(latencies)/1000, sum_of_pkt_sizes,failed,successes

def main():
    if len(sys.argv) != 3:
        print("Usage: python3 part_B.py <path_to_pcap_file> <save_path>")
        sys.exit(1)
        
    pcap_path = sys.argv[1]
    save_path = sys.argv[2]
    latencies, successes, failures, total_time, sum_of_pkt_sizes,failed_dom,successes_dom = resolve_dns_queries(pcap_path)
    
    avg_latency = sum(latencies)/len(latencies) if latencies else 0
    throughput_queries = successes / total_time if total_time > 0 else 0
    throughput_Bps = sum_of_pkt_sizes / total_time if total_time > 0 else 0
    throug_print = f"{throughput_Bps*8:.3f} bps" if throughput_Bps*8 < 1000 else f"{throughput_Bps*8/1000:.3f} Kbps"
    print("\n" + "="*35)
    print("      DNS Performance Results")
    print("="*35)
    print(f"Successfully Resolved: {successes}")
    print(f"Failed Resolutions:    {failures}")
    print(f"Average Lookup Latency:  {avg_latency:.3f} ms")
    print(f"Average Throughput:      {throughput_queries:.3f} queries/s")
    print(f"                         {throug_print}")
    print("="*35)
    with open(save_path + "_success.json", 'w') as f:
        f.write(json.dumps(successes_dom,indent=4))
    with open(save_path + "_failed.json", 'w') as f:
        f.write(json.dumps(failed_dom,indent=4))

if __name__ == "__main__":
    main()