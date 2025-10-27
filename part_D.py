import subprocess
import time
import sys
import dpkt
from helpers import is_dns_query,DNSPacket
import prettytable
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
    url_count = 0
    domains = []
    bytes_sent_from_client = []
    latencies = []
    success_count = 0
    failed_count = 0
    status = []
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
                    success_count += 1
                    bytes_sent_from_client.append(len(udp.data))
                    print(f"Success: {domain}{' '*20}\r",end='')
                    status.append("success")
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    # indicates no response.. so request simply failed.
                    latencies.append(15*1000)
                    failed_count += 1
                    bytes_sent_from_client.append(len(udp.data)) # no response means no size.
                    print(f"Failed: {domain}{' '*20}\r",end='')
                    status.append("failure")
                except NoRecords_sad_emoji as e:
                    end_time = time.time()
                    latency = (end_time - start_time) * 1000 # in milliseconds
                    latencies.append(latency)
                    bytes_sent_from_client.append(len(udp.data))
                    failed_count += 1
                    print(f"Failed: {domain}{' '*20}\r",end='')
                    status.append("failure")
    
    print()
    # print(failed)
    
    return latencies, success_count, failed_count,domains, bytes_sent_from_client,status

def main():
    if len(sys.argv) != 3:
        print("Usage: python3 part_D.py <path_to_pcap_file> <save_path>")
        sys.exit(1)
        
    pcap_path = sys.argv[1]
    save_path = sys.argv[2]
    latencies, success_count, failed_count,domains, bytes_sent_from_client,status = resolve_dns_queries(pcap_path)
    
    results = [{
			'domain': domain,
			'time_taken': latency,
			'status': stat,
			'sent_bytes': sent_bytes
		} for domain,latency,stat,sent_bytes in zip(domains,latencies,status,bytes_sent_from_client)]
    
    print("\n" + "="*50)
    print("DNS Results First 10 Queries".center(50))
    print("="*50)
    print(f"Successfully Resolved: {success_count}")
    print(f"Failed Resolutions:    {failed_count}")
    print(f"S.No.  Domain\t\tLookup Latencies\tBytes sent from client")
    tab = prettytable.PrettyTable(['S.No.','Domain','Latency','Success?','Bytes sent from client'])
    for idx,val in enumerate(latencies,1):
        tab.add_row([idx,domains[idx-1],f"{val:.3f} ms",status[idx-1], f"{bytes_sent_from_client[idx-1]} B"])

    print(tab.get_string())
    
    with open(f'{save_path}.json','w') as f:
        f.write(json.dumps(results,indent=4))
    
if __name__ == "__main__":
    main()