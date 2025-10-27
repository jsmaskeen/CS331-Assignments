import subprocess
import time
import sys
import dpkt
from helpers import is_dns_query,DNSPacket
import json
import re

patt = re.compile(r'ANSWER\: (\d+)')

class NoRecords_sad_emoji(Exception):
    def __init__(self, *args,failed_resp_sz=0):
        super().__init__(*args)
        self.failed_resp_sz = failed_resp_sz
        

# # process a pcap file, extract DNS queries (UDP port 53),
# # and send them to the custom DNS server with an added custom header.
def resolve_dns_queries(pcap_path):
    print(f"Starting DNS resolution for {pcap_path}...")
    latencies = []
    failed_latencies = []
    success_count = 0
    fail_count = 0
    failed = []
    successes = []
    sum_of_pkt_sizes = 0
    fail_sum_of_pkt_sizes = 0
    url_count = 0
    domains = []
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
                if url_count == 10:
                    break
                url_count+=1
                domains.append(DNSPacket(udp.data).get_domain())
                start_time = time.time()
                try:
                    domain = DNSPacket(udp.data).get_domain()
                    output = subprocess.run(
                        ['dig', '+tries=1', '+time=15', domain, 'A'], 
                        check=True, 
                        capture_output=True,
                        timeout=15
                    )
                    end_time = time.time()
                    mtch = re.search(r"MSG SIZE\s+rcvd:\s+(\d+)", output.stdout.decode())
                    if mtch:
                        resp_size = int(mtch.group(1))
                    else:
                        resp_size = 0
                    answer_count = int(patt.findall(output.stdout.decode('utf-8'))[0])
                    if answer_count == 0:
                        raise NoRecords_sad_emoji("No records found!", failed_resp_sz=resp_size)
                    
                    latency = (end_time - start_time) * 1000 # in milliseconds
                    latencies.append(latency)
                    successes.append((domain,latency))
                    success_count += 1
                    sum_of_pkt_sizes+= len(udp.data) + resp_size
                    print(f"Success: {domain}{' '*20}\r",end='')
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    # indicates no response.. so request simply failed.
                    failed_latencies.append(15*1000)
                    fail_count += 1
                    fail_sum_of_pkt_sizes+= len(udp.data) # no response means no size.
                    print(f"Failed: {domain}{' '*20}\r",end='')
                    failed.append((domain,15*1000))
                except NoRecords_sad_emoji as e:
                    end_time = time.time()
                    latency = (end_time - start_time) * 1000 # in milliseconds
                    failed_latencies.append(latency)
                    fail_sum_of_pkt_sizes+= len(udp.data) + e.failed_resp_sz
                    fail_count += 1
                    print(f"Failed: {domain}{' '*20}\r",end='')
                    failed.append((domain,latency))
    
    print()
    # print(failed)
    
    return latencies, success_count, fail_count, sum(latencies)/1000, sum_of_pkt_sizes,failed,successes,failed_latencies,fail_sum_of_pkt_sizes

def main():
    if len(sys.argv) != 3:
        print("Usage: python3 part_B.py <path_to_pcap_file> <save_path>")
        sys.exit(1)
        
    pcap_path = sys.argv[1]
    save_path = sys.argv[2]
    latencies, successes, failures, totalsuccess_time, sum_of_pkt_sizes,failed_dom,successes_dom,failed_latencies,fail_sum_of_pkt_sizes = resolve_dns_queries(pcap_path)
    
    avg_latency = sum(latencies)/len(latencies) if latencies else 0
    successful_query_rate = successes / totalsuccess_time if totalsuccess_time > 0 else 0
    overall_query_rate = (successes+failures)/ (totalsuccess_time + sum(failed_latencies)/1000)
    success_throughput = sum_of_pkt_sizes/totalsuccess_time
    overall_throughput = (sum_of_pkt_sizes+fail_sum_of_pkt_sizes) / (totalsuccess_time + sum(failed_latencies)/1000)
    
    throug_print  = lambda throughput_Bps:  f"{throughput_Bps*8:.3f} bps" if throughput_Bps*8 < 1000 else f"{throughput_Bps*8/1000:.3f} Kbps"
    
    print("\n" + "="*50)
    print("DNS Performance Results".center(50))
    print("="*50)
    print(f"Successfully Resolved:                    {successes}")
    print(f"Failed Resolutions:                       {failures}")
    print(f"Average Lookup Latency (only successes):  {avg_latency:.3f} ms")
    print(f"Successful Query Rate:                    {successful_query_rate:.3f} queries/s")
    print(f"Overall Query Rate:                       {overall_query_rate:.3f} queries/s")
    print(f"Successful Resolution Throughput:         {throug_print(success_throughput)}")
    print(f"Overall Resolution Throughput:            {throug_print(overall_throughput)}")
    print("="*50)
    with open(save_path + "_success.json", 'w') as f:
        f.write(json.dumps(successes_dom,indent=4))
    with open(save_path + "_failed.json", 'w') as f:
        f.write(json.dumps(failed_dom,indent=4))

if __name__ == "__main__":
    main()