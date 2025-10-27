import argparse
import time
import datetime
import dpkt
import socket
import struct
from helpers import is_dns_query, DNSPacket, print_dns_packet
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from cache import DNSCache
from log import ResolutionLog, LogItem

ROOT_NAME_SERVERS = ["198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10", "192.5.5.241", "192.112.36.4", "198.97.190.53", "192.36.148.17", "192.58.128.30", "193.0.14.129", "199.7.83.42", "202.12.27.33"]
LOCAL_IP = '10.0.0.5' 
LOCAL_PORT = 53
BUFFER_SIZE = 512
QUERY_TIMEOUT = 3.0
LOG_FILE = "dns_resolver.log"
DNS_SERVER_CACHE = DNSCache()

def send_query(ip, port, query):
	with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
		sock.settimeout(QUERY_TIMEOUT)
		try:
			sock.sendto(query, (ip, port))
			response, _ = sock.recvfrom(BUFFER_SIZE)
			dns_pkt = dpkt.dns.DNS(response)

			assert dns_pkt.id == struct.unpack("!H", query[:2])[0], "Transaction ID mismatch"

			return dns_pkt
		except socket.timeout:
			raise RuntimeError("Socket Timeout")

def lookup_glue_ns(ns_domain, dns_packet):
	for additional in dns_packet.ar:
		if additional.type == dpkt.dns.DNS_A and additional.name.lower() == ns_domain.lower():
			return socket.inet_ntoa(additional.rdata)
	return None

def resolve_dns(tx_id, domain_name, ip=None, verbose=False, show_logs=False, depth=0, resolution_log=None, rec_desired=True):
	if resolution_log is None:
		resolution_log = ResolutionLog()
		resolution_log.start_resolution()
  
	def get_step_name():
		if depth == 0:
			return "Root"
		elif depth == 1:
			return "TLD"
		else:
			return "Authoritative"

	if ip is None:
		# We are sure this is the first resolution step try to start somewhere from the cache if possible (skip some steps)
		if DNS_SERVER_CACHE is not None and DNS_SERVER_CACHE.enabled:
			# resolution_log.step(0) # Cache lookup doesn't send any packet to a DNS Server

			start_time = time.time()
			cached_ip, is_final = DNS_SERVER_CACHE.get(domain_name)
			end_time = time.time()
			rtt = (end_time - start_time) * 1000  # in milliseconds

			if cached_ip is not None:
				if verbose:
					print(f"Cache hit for {domain_name}: {cached_ip} (RTT: {rtt:.2f} ms)")
				
				log_item = LogItem(
					timestamp=datetime.datetime.now(),
					domain_name=domain_name,
					resolution_mode="Cache",
					ip=LOCAL_IP,
					resolution_step="Cache",
					response_or_referral="Response" if is_final else "Referral",
					rtt=rtt,
					cache_status="Hit",
					res=cached_ip
				)
				log_item.append_to_file(LOG_FILE)
    
				if show_logs:
					print(log_item)

				if is_final:
					resolution_log.end_resolution("Success")
					resolution_log.append_to_file(LOG_FILE)

					if show_logs:
						print(resolution_log)

					resp = dpkt.dns.DNS()  # Placeholder for final response packet
					resp.id = tx_id
					resp.qr = 1
					resp.aa = 1
					resp.rcode = 0
					resp.qd = [dpkt.dns.DNS.Q(name=domain_name, type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN)]
					resp.an = [dpkt.dns.DNS.RR(name=domain_name, type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN, ttl=300, rdata=socket.inet_aton(cached_ip))]

					return cached_ip, resp.pack()
				else:
					try:
						if verbose:
							print(f"Cache provided referral for {domain_name}, continuing resolution from {cached_ip}.")
						res = resolve_dns(tx_id, domain_name, cached_ip, verbose, show_logs, depth + 1, resolution_log=resolution_log, rec_desired=rec_desired)

						assert resolution_log.resolution_end_time is not None, "Resolution log should be ended in recursive call"
						return res
					except RuntimeError as e:
						if verbose:
							print(f"Error resolving {domain_name} via cached referral {cached_ip}: {e} switching to root servers.")

						assert resolution_log.resolution_end_time is None, "Resolution log should be not have ended in recursive call"
			else:
				if verbose:
					print(f"No cache entry for {domain_name}, starting from root servers.")
				
				log_item = LogItem(
					timestamp=datetime.datetime.now(),
					domain_name=domain_name,
					resolution_mode="Cache",
					ip=LOCAL_IP,
					resolution_step="Cache",
					response_or_referral=None,
					rtt=rtt,
					cache_status="Miss",
					res=None
				)
				log_item.append_to_file(LOG_FILE)

				if show_logs:
					print(log_item)

		for server in ROOT_NAME_SERVERS:
			try: 
				resp = resolve_dns(tx_id, domain_name, server, verbose, show_logs, depth=0, resolution_log=resolution_log, rec_desired=rec_desired)
			except RuntimeError as e:
				if verbose:
					print(f"Error resolving {domain_name} via {server}: {e}")
				continue

			assert resolution_log.resolution_end_time is not None, "Resolution log should be ended in recursive call"
			return resp

		resolution_log.end_resolution("Failure")
		resolution_log.append_to_file(LOG_FILE)
  
		if show_logs:
			print(resolution_log)

		return None, None
	
	start_time = time.time()
	dns_packet = dpkt.dns.DNS()
	dns_packet.id = tx_id
	dns_packet.rd = 1 if rec_desired else 0
	dns_packet.qr = 0
	dns_packet.qd = [dpkt.dns.DNS.Q(name=domain_name, type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN)]
	resolution_log.step(len(dns_packet.pack()))

	if verbose:
		print(f"Request Packet, sent to ip: {ip}:")
		print_dns_packet(dns_packet.pack())

	try:
		resp = send_query(ip, 53, dns_packet.pack())
	except RuntimeError as e:
		if verbose:
			print(f"Error sending query to {ip}: {e}")
   
		log_item = LogItem(
			timestamp=datetime.datetime.now(),
			domain_name=domain_name,
			resolution_mode="NA",
			ip=ip,
			resolution_step=get_step_name(),
			response_or_referral="Timeout",
			rtt=None,
			cache_status=None,
			res=None
		)
		log_item.append_to_file(LOG_FILE)
  
		if show_logs:
			print(log_item)
   
		raise e

	assert resp is not None, "Response should not be None here"
 
	if resp.qr != dpkt.dns.DNS_R:
		if verbose:
			print("Didn't receive a response packet")

		log_item = LogItem(
			timestamp=datetime.datetime.now(),
			domain_name=domain_name,
			resolution_mode="NA",
			ip=ip,
			resolution_step=get_step_name(),
			response_or_referral="Invalid Response",
			rtt=None,
			cache_status=None,
			res=None
		)
		log_item.append_to_file(LOG_FILE)
		resolution_log.end_resolution("Failure")
		resolution_log.append_to_file(LOG_FILE)

		if show_logs:
			print(log_item)
			print(resolution_log)
		
		return None, None

	if verbose:
		print("Response Packet:")
		print_dns_packet(resp.pack())
  
	end_time = time.time()
	rtt = (end_time - start_time) * 1000  # in milliseconds
	recursion_used = resp.ra == 1
  
	if len(resp.an) > 0:
		for answer in resp.an:
			if answer.type == dpkt.dns.DNS_A:
				if DNS_SERVER_CACHE is not None:
					DNS_SERVER_CACHE.set(domain_name, socket.inet_ntoa(answer.rdata), True)

				log_item = LogItem(
					timestamp=datetime.datetime.now(),
					domain_name=domain_name,
					resolution_mode="Recursive" if recursion_used else "Iterative",
					ip=ip,
					resolution_step="Root" if depth == 0 else "TLD" if depth == 1 else "Authoritative",
					response_or_referral="Response",
					rtt=rtt,
					cache_status=None,
					res=socket.inet_ntoa(answer.rdata)
				)

				log_item.append_to_file(LOG_FILE)
				resolution_log.end_resolution("Success")
				resolution_log.append_to_file(LOG_FILE)

				if show_logs:
					print(log_item)
					print(resolution_log)

				return socket.inet_ntoa(answer.rdata), resp.pack()

			elif answer.type == dpkt.dns.DNS_CNAME:
				cname = answer.cname
				log_item = LogItem(
					timestamp=datetime.datetime.now(),
					domain_name=domain_name,
					resolution_mode="Recursive" if recursion_used else "Iterative",
					ip=ip,
					resolution_step=get_step_name(),
					response_or_referral="CNAME",
					rtt=rtt,
					cache_status=None,
					res=cname
				)
				log_item.append_to_file(LOG_FILE)

				if show_logs:
					print(log_item)

				try: 
					resolved_ip, final_resp = resolve_dns(tx_id, cname, ip, verbose, show_logs, depth + 1, resolution_log=resolution_log, rec_desired=rec_desired)
					if resolved_ip is not None:

						if DNS_SERVER_CACHE is not None:
							DNS_SERVER_CACHE.set(cname, resolved_ip, True)
							DNS_SERVER_CACHE.set(domain_name, resolved_ip, True)

						assert resolution_log.resolution_end_time is not None, "Resolution log should be ended in recursive call"
						return resolved_ip, final_resp
				except RuntimeError as e:
					if verbose:
						print(f"Error resolving CNAME {cname} via {ip}: {e}")
					continue

	if len(resp.ns) > 0:
		for authority in resp.ns:
			if authority.type == dpkt.dns.DNS_NS:
				log_item = LogItem(
					timestamp=datetime.datetime.now(),
					domain_name=domain_name,
					resolution_mode="Recursive" if recursion_used else "Iterative",
					ip=ip,
					resolution_step=get_step_name(),
					response_or_referral="Referral",
					rtt=rtt,
					cache_status=None,
					res=authority.nsname
				)
				log_item.append_to_file(LOG_FILE)

				if show_logs:
					print(log_item)
    
				ns_domain = authority.nsname
				ns_ip = lookup_glue_ns(ns_domain, resp)
				if ns_ip is not None:
					# TODO: Fix this: If it is scoreboard.interiit.in and interiit.in, then the nameserver name is same as interiit.in
					if DNS_SERVER_CACHE is not None:
						# Cache the NS record
						DNS_SERVER_CACHE.set(authority.name, ns_ip, False)
						DNS_SERVER_CACHE.set(ns_domain, ns_ip, True)

					try:
						final_ip, final_resp = resolve_dns(tx_id, domain_name, ns_ip, verbose, show_logs, depth + 1, resolution_log=resolution_log, rec_desired=rec_desired)
						assert resolution_log.resolution_end_time is not None, "Resolution log should be ended in recursive call"
						return final_ip, final_resp
					except RuntimeError as e:
						if verbose:
							print(f"Error resolving {domain_name} via {ns_ip}: {e}")
						continue
				else:
					try:
						ns_log = ResolutionLog()
						ns_log.start_resolution()
						ns_ip, _ = resolve_dns(tx_id, ns_domain, None, verbose, show_logs, depth=0, resolution_log=ns_log, rec_desired=rec_desired)

						assert ns_log.resolution_end_time is not None, "NS resolution log should be ended in recursive call"

						resolution_log.steps += ns_log.steps
						resolution_log.sent_bytes += ns_log.sent_bytes

						if ns_ip is not None:
							if DNS_SERVER_CACHE is not None:
								# Cache the NS record
								DNS_SERVER_CACHE.set(authority.name, ns_ip, False)
								DNS_SERVER_CACHE.set(ns_domain, ns_ip, True)
        
							final_ip, final_resp = resolve_dns(tx_id, domain_name, ns_ip, verbose, show_logs, depth + 1, resolution_log=resolution_log, rec_desired=rec_desired)
							assert resolution_log.resolution_end_time is not None, "Resolution log should be ended in recursive call"
							return final_ip, final_resp
					except RuntimeError as e:
						if verbose:
							print(f"Error resolving NS {ns_domain} via root servers: {e}")
						continue

	if resolution_log.resolution_end_time is None:
		resolution_log.end_resolution("Failure")
		resolution_log.append_to_file(LOG_FILE)
		if show_logs:
			print(resolution_log)

	return None, None

def process_domain(id, domain_name,rec_desired=True):
	"""Process a single domain resolution"""
	print(f"Resolving: {domain_name}")
	item = ResolutionLog()
	item.start_resolution()
	response, _ = resolve_dns(id, domain_name, resolution_log=item,rec_desired=rec_desired)
	print(f"Response for {domain_name}: {response}")
	return domain_name, response, item

# conda activate cs202 && python dns_resolver.py
def test_pcaps():
	# domain = "www.facebook.com"
	# response = resolve_dns(0, domain, show_logs=True)
	# print(DNS_SERVER_CACHE.cache)
	# response = resolve_dns(0, "localhost.re", show_logs=True)
	# print(DNS_SERVER_CACHE.cache)
	# # response = resolve_dns(0, "www.google.com", show_logs=True)
	# # print(f"DNS response for {domain}: {response}")
	# exit(0)
	filenames = ["./host_pcaps/PCAP_1_H1.pcap", "./host_pcaps/PCAP_2_H2.pcap", "./host_pcaps/PCAP_3_H3.pcap", "./host_pcaps/PCAP_4_H4.pcap"]
	success = fail = 0
	latency = 0
	steps = 0
	failed = []
	rec_desired = True
	# resolve_dns("mwzip.com", verbose=True)
	for filename in filenames:
		print("Processing file:", filename)
		with open(filename, "rb") as f:
			pcap = dpkt.pcap.Reader(f)

			domains_to_resolve = []
			for ts, buf in pcap:
				eth = dpkt.ethernet.Ethernet(buf)
				if not isinstance(eth.data, dpkt.ip.IP):
					continue
				ip = eth.data
				if not isinstance(ip.data, dpkt.udp.UDP):
					continue
				udp = ip.data
				if udp.dport != 53:
					continue
				if not is_dns_query(udp.data):
					continue
				
				domain_name = DNSPacket(udp.data).get_domain()
				tx_id = DNSPacket(udp.data).get_id()
				domains_to_resolve.append((tx_id, domain_name))

			with ThreadPoolExecutor(max_workers=10) as executor:
				future_to_domain = {executor.submit(process_domain, tx_id, domain_name,rec_desired): domain_name for tx_id, domain_name in domains_to_resolve}

				for future in as_completed(future_to_domain):
					domain_name, response, log = future.result()
					if response is not None:
						latency += log.total_resolution_time
						success += 1
					else:
						fail += 1
						failed.append(domain_name)
					steps += log.steps

	print(f"Total Success: {success}, Total Fail: {fail}, Average Latency: {latency / (success) if success > 0 else 0}ms, Total Steps: {steps}")
	if fail > 0:
		print("Failed Domains:")
		for domain in failed:
			print("-", domain)   
   
def handle_client(sock, data, client_address,not_rec_dir = False):
    if not is_dns_query(data):
        print(f"Received non-DNS query from {client_address[0]}, ignoring.")
        return
	
    dns_pkt = DNSPacket(data)	
    domain_name = dns_pkt.get_domain()
    tx_id = dns_pkt.get_id()
    if not not_rec_dir:
        recursion_desired = dns_pkt.get_recursion_desired()
    else:
        recursion_desired = False

    print(f"Received query for {domain_name} from {client_address[0]}")

    ip, response_data = resolve_dns(tx_id, domain_name, rec_desired=recursion_desired, verbose=False, show_logs=True)
    if response_data is not None:
        sock.sendto(response_data, client_address)
        print(f"Resolved {domain_name} to {ip} and sent response to {client_address[0]}")
    else:
        dns_pkt.set_response_bit()
        sock.sendto(dns_pkt.data, client_address)  # Send back original query as failure indication
        print(f"Failed to resolve {domain_name}")
    

def start_server(not_rec_dir=False):
	print(f"Starting DNS Resolver on {LOCAL_IP}:{LOCAL_PORT}...")

	try:
		sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
		sock.bind((LOCAL_IP, LOCAL_PORT))

		print("DNS Resolver is now listening...")

		while True:
			data, client_address = sock.recvfrom(BUFFER_SIZE)
			threading.Thread(target=handle_client, args=(sock, data, client_address,not_rec_dir)).start()

	except Exception as e:
		print(f"\nAn error occurred: {e}")
	finally:
		if 'sock' in locals():
			sock.close()
			print("Socket closed.")
   

 
def handle_client_minimal(sock, data, client_address):
    if not is_dns_query(data):
        print(f"Received non-DNS query from {client_address[0]}, ignoring.")
        return
	
    dns_pkt = DNSPacket(data)	
    domain_name = dns_pkt.get_domain()
    tx_id = dns_pkt.get_id()
    recursion_desired = dns_pkt.get_recursion_desired()
    resolver_log_minimal = ResolutionLog()
    
    print(f"Received query for {domain_name} from {client_address[0]}")

    ip, response_data = resolve_dns(tx_id, domain_name, rec_desired=recursion_desired, verbose=False, show_logs=False,resolution_log=resolver_log_minimal)
    if response_data is not None:
        sock.sendto(response_data, client_address)
        print(f"-----------\nResolved {domain_name} to {ip} and\nDetails:\nSteps: {resolver_log_minimal.steps}\nBytes Sent: {resolver_log_minimal.sent_bytes}\nsent response to {client_address[0]}\n---------\n")
    else:
        dns_pkt.set_response_bit()
        sock.sendto(dns_pkt.data, client_address)  # Send back original query as failure indication
        print(f"Failed to resolve {domain_name}")
    

def start_server_mininal():
	print(f"Starting Minimal log DNS Resolver on {LOCAL_IP}:{LOCAL_PORT}...")

	try:
		sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
		sock.bind((LOCAL_IP, LOCAL_PORT))

		print("DNS Resolver is now listening...")

		while True:
			data, client_address = sock.recvfrom(BUFFER_SIZE)
			threading.Thread(target=handle_client_minimal, args=(sock, data, client_address)).start()

	except Exception as e:
		print(f"\nAn error occurred: {e}")
	finally:
		if 'sock' in locals():
			sock.close()
			print("Socket closed.")
   
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="DNS Resolver")
    parser.add_argument("--use-cache", action="store_true", help="Enable DNS caching")
    parser.add_argument("--cache-size", type=int, default=None, help="Set DNS cache size limit")
    parser.add_argument("--log-file", type=str, default="dns_resolver.log", help="Log file path")
    parser.add_argument("--just-show-steps-bytes", action="store_true", help="selective log")
    parser.add_argument("--not-recdir", action="store_true", help="set if you dont require recursion")
    args = parser.parse_args()
    if args.use_cache:
        DNS_SERVER_CACHE.enable()
        DNS_SERVER_CACHE.set_size_limit(args.cache_size)
    if args.log_file:
        LOG_FILE = args.log_file
    if not args.just_show_steps_bytes:
        start_server(args.not_recdir)
    # DNS_SERVER_CACHE.disable()
    # test_pcaps()
    # DNS_SERVER_CACHE.enable()
    # test_pcaps()
    start_server_mininal()