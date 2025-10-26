import dpkt
import socket
import struct
from helpers import is_dns_query, DNSPacket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

ROOT_NAME_SERVERS = ["198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10", "192.5.5.241", "192.112.36.4", "198.97.190.53", "192.36.148.17", "192.58.128.30", "193.0.14.129", "199.7.83.42", "202.12.27.33"]
LOCAL_IP = '10.0.0.5' 
LOCAL_PORT = 53
BUFFER_SIZE = 512
QUERY_TIMEOUT = 1.0

class LogItem:
    def __init__(self, timestamp, domain_name, resolution_mode, ip, resolution_step, rtt, cache_status):
        self.timestamp = timestamp
        self.domain_name = domain_name
        self.resolution_mode = resolution_mode
        self.ip = ip
        self.resolution_step = resolution_step
        self.rtt = rtt
        self.cache_status = cache_status
        
    def to_dict(self):
        return {
			"timestamp": self.timestamp,
			"domain_name": self.domain_name,
			"resolution_mode": self.resolution_mode,
			"ip": self.ip,
			"resolution_step": self.resolution_step,
			"rtt": self.rtt,
			"cache_status": self.cache_status
		}
        
    def __repr__(self):
        return f"{self.timestamp} - {self.domain_name} - {self.resolution_mode} - {self.ip} - Step: {self.resolution_step} - RTT: {self.rtt}ms - Cache: {self.cache_status}"

class ResolutionLog:
    def __init__(self):
        self.logs = []
        self.total_resolution_time = None
        self.resolution_start_time = None
        self.resolution_end_time = None
        self.status = None
        
    def add_log(self, log_item):
        self.logs.append(log_item)

    def start_resolution(self):
        self.resolution_start_time = dpkt.dpkt_getts()

    def end_resolution(self):
        self.resolution_end_time = dpkt.dpkt_getts()
        if self.resolution_start_time is not None:
            self.total_resolution_time = self.resolution_end_time - self.resolution_start_time
    
    def set_status(self, status):
        self.status = status
    
    def __repr__(self):
        return f"Resolution Complete - Status: {self.status} - Total Time: {self.total_resolution_time}s - Steps: {len(self.logs)}"

class DNSCache:
    def __init__(self):
        self.cache = {}

    def get(self, domain_name):
        return self.cache.get(domain_name, None)

    def set(self, domain_name, ip):
        self.cache[domain_name] = ip

def print_dns_packet(packet):
	def read_labels(pos):
		data = packet
		labels = []
		while True: # end of labels
			length = data[pos]
			if length == 0:
				break
			if length & 0b11000000 == 0b11000000:
				pointer = struct.unpack("!H", data[pos : pos + 2])[0] & 0b0011111111111111
				labels.extend(read_labels(pointer))
				break
			labels.append(data[pos + 1 : pos + 1 + length].decode(errors="ignore"))
			pos += length + 1
		return labels

		
	data = packet
	print("DNS Packet Overview".center(50,'='))
	# Header 
	if len(data) < 12:
		raise ValueError("Too short to be DNS packet")

	(transaction_id, flags, qd_len, an_len, ns_len, ar_len) = struct.unpack("!6H", data[:12])
	
	qr = (flags >> 15) & 1
	opcode = (flags >> 11) & 0xF
	aa = (flags >> 10) & 1
	trucna = (flags >> 9) & 1
	recur_desir = (flags >> 8) & 1
	recur_avail = (flags >> 7) & 1
	resp_code = flags & 0xF

	print(f"Header (12 bytes):")
	print(f" |- Transaction ID: {transaction_id} (0x{transaction_id:04x})")
	print(f" |- Flags: 0x{flags:04x}")
	print(f" | |- QR:	 {qr} ({'Response' if qr else 'Query'})")
	print(f" | |- Opcode: {opcode} ({'Standard Query' if opcode == 0 else 'Other'})")
	print(f" | |- AA:	 {aa} (Authoritative Answer)")
	print(f" | |- TC:	 {trucna} (Truncated)")
	print(f" | |- RD:	 {recur_desir} (Recursion Desired)")
	print(f" | |- RA:	 {recur_avail} (Recursion Available)")
	print(f" | |- RCODE:  {resp_code} (Response Code)\n")
	print(f" |- Questions: {qd_len}")
	print(f" |- Answer RRs: {an_len}")
	print(f" |- Authority RRs: {ns_len}")
	print(f" |- Additional RRs: {ar_len}")
	
	pos = 12

	# question section
	if qd_len > 0:
		print("-" * 40)
		print("Question Section:")
	for i in range(qd_len):
		labels = []
		while True:
			length = data[pos]
			if length == 0:
				pos += 1
				break
			if (length & 0b11000000) == 0b11000000: # Compression pointer
				pos += 2
				pointer = struct.unpack("!H", data[pos-2:pos])[0] & 0b0011111111111111
				labels.extend(read_labels(pointer))
				break
			labels.append(data[pos + 1 : pos + 1 + length].decode(errors="ignore"))
			pos += length + 1
		qname = ".".join(labels)
		qtype, qclass = struct.unpack("!2H", data[pos:pos+4])
		pos += 4
		print(f" |- Query {i+1}:")
		print(f" | |- Name:  {qname}")
		print(f" | |- Type:  {qtype} ({'A (IPv4)' if qtype == 1 else 'Other'})")
		print(f" | |- Class: {qclass} ({'IN (Internet)' if qclass == 1 else 'Other'})")

	# answer, authority, and additional sections 
	sections = [("Answer", an_len), ("Authority", ns_len), ("Additional", ar_len)]
	for name, count in sections:
		if count > 0:
			print("-" * 40)
			print(f"{name} Section:")
		for i in range(count):
			rr_start_pos = pos
			# Read the domain name, which could be a pointer
			rr_name_labels = read_labels(pos)
			rr_name = ".".join(rr_name_labels)
			
			temp_pos = rr_start_pos
			while True:
				length = data[temp_pos]
				if (length & 0b11000000) == 0b11000000: # Compression pointer
					temp_pos += 2
					break
				temp_pos += length + 1
				if length == 0:
					break
			pos = temp_pos
			
			rtype, rclass, ttl, rdlength = struct.unpack("!2HIH", data[pos:pos+10])
			pos += 10
			
			rdata = data[pos:pos+rdlength]
			
			print(f" |- Resource Record {i+1}:")
			print(f" | |- Name:  {rr_name}")
			print(f" | |- Type:  {rtype}")
			print(f" | |- Class: {rclass}")
			print(f" | |- TTL:   {ttl} seconds")
			print(f" | |- Len:   {rdlength} bytes")
			
			# some common records
			if rtype == 1: # A record
				ip = ".".join(map(str, rdata))
				print(f" | |- Addr:  {ip}")
			elif rtype == 5: # CNAME record
				cname_labels = read_labels(pos)
				print(f" | |- CNAME: {'.'.join(cname_labels)}")
			else:
				print(f" | |- Data:  {rdata.hex()}")
			
			pos += rdlength
	
	print("="*50, end='\n\n')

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

def resolve_dns(tx_id, domain_name, ip=None, verbose=False, show_logs=False, depth=0):
	if ip is None:
		for server in ROOT_NAME_SERVERS:
			try: 
				resp = resolve_dns(tx_id, domain_name, server, verbose, show_logs, depth=0)
			except RuntimeError as e:
				if verbose:
					print(f"Error resolving {domain_name} via {server}: {e}")
				continue
			return resp

		return None, None
    
	dns_packet = dpkt.dns.DNS()
	dns_packet.id = tx_id
	dns_packet.qr = 0
	dns_packet.qd = [dpkt.dns.DNS.Q(name=domain_name, type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN)]

	if verbose:
		print(f"Request Packet, sent to ip: {ip}:")
		print_dns_packet(dns_packet.pack())

	try:
		resp = send_query(ip, 53, dns_packet.pack())
	except RuntimeError as e:
		if verbose:
			print(f"Error sending query to {ip}: {e}")
		raise e

	assert resp is not None, "Response should not be None here"
 
	if resp.qr != dpkt.dns.DNS_R:
		if verbose:
			print("Didn't receive a response packet")
		return None, None

	if verbose:
		print("Response Packet:")
		print_dns_packet(resp.pack())
  
	if len(resp.an) > 0:
		for answer in resp.an:
			if answer.type == dpkt.dns.DNS_A:
				return socket.inet_ntoa(answer.rdata), resp.pack()

			elif answer.type == dpkt.dns.DNS_CNAME:
				cname = answer.cname
				try: 
					ip, final_resp = resolve_dns(tx_id, cname, ip, verbose, show_logs, depth + 1)
					if ip is not None:
						return ip, final_resp
				except RuntimeError as e:
					if verbose:
						print(f"Error resolving CNAME {cname} via {ip}: {e}")
					continue

	if len(resp.ns) > 0:
		for authority in resp.ns:
			if authority.type == dpkt.dns.DNS_NS:
				ns_domain = authority.nsname
				ns_ip = lookup_glue_ns(ns_domain, resp)
				if ns_ip is not None:
					try:
						ip, final_resp = resolve_dns(tx_id, domain_name, ns_ip, verbose, show_logs, depth + 1)
						return ip, final_resp
					except RuntimeError as e:
						if verbose:
							print(f"Error resolving {domain_name} via {ns_ip}: {e}")
						continue
				else:
					try:
						ns_ip, _ = resolve_dns(tx_id, ns_domain, None, verbose, show_logs)
						if ns_ip is not None:
							ip, final_resp = resolve_dns(tx_id, domain_name, ns_ip, verbose, show_logs)
							return ip, final_resp
					except RuntimeError as e:
						if verbose:
							print(f"Error resolving NS {ns_domain} via root servers: {e}")
						continue
	return None, None

# teachmyass.info
# conda activate cs202 && python dns_resolver.py
def test_pcaps():
	# domain = "stkpro.ru"
	# response = resolve_dns(domain, verbose=True)
	# print(f"DNS response for {domain}: {response}")
	# exit(0)
	filenames = ["./host_pcaps/PCAP_1_H1.pcap", "./host_pcaps/PCAP_2_H2.pcap", "./host_pcaps/PCAP_3_H3.pcap", "./host_pcaps/PCAP_4_H4.pcap"][1:2]
	success = fail = 0
	failed = []
	# resolve_dns("mwzip.com", verbose=True)
	for filename in filenames:
		print("Processing file:", filename)
		with open(filename, "rb") as f:
			pcap = dpkt.pcap.Reader(f)			
			def process_domain(id, domain_name):
				"""Process a single domain resolution"""
				print(f"Resolving: {domain_name}")
				response, _ = resolve_dns(id, domain_name)
				print(f"Response for {domain_name}: {response}")
				return domain_name, response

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
				future_to_domain = {executor.submit(process_domain, tx_id, domain_name): domain_name for tx_id, domain_name in domains_to_resolve}
				
				for future in as_completed(future_to_domain):
					domain_name, response = future.result()
					if response is not None:
						success += 1
					else:
						fail += 1
						failed.append(domain_name)

	print(f"Total Success: {success}, Total Fail: {fail}")
	if fail > 0:
		print("Failed Domains:")
		for domain in failed:
			print("-", domain)
   
   
def handle_client(sock, data, client_address):
    if not is_dns_query(data):
        print(f"Received non-DNS query from {client_address[0]}, ignoring.")
        return
	
    dns_pkt = DNSPacket(data)	
    domain_name = dns_pkt.get_domain()
    tx_id = dns_pkt.get_id()

    print(f"Received query for {domain_name} from {client_address[0]}")

    ip, response_data = resolve_dns(tx_id,domain_name, verbose=False)
    if response_data is not None:
        sock.sendto(response_data, client_address)
        print(f"Resolved {domain_name} to {ip} and sent response to {client_address[0]}")
    else:
        print(f"Failed to resolve {domain_name}")
    

def start_server():
	print(f"Starting DNS Resolver on {LOCAL_IP}:{LOCAL_PORT}...")

	try:
		sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
		sock.bind((LOCAL_IP, LOCAL_PORT))

		print("DNS Resolver is now listening...")

		while True:
			data, client_address = sock.recvfrom(BUFFER_SIZE)
			threading.Thread(target=handle_client, args=(sock, data, client_address)).start()

	except Exception as e:
		print(f"\nAn error occurred: {e}")
	finally:
		if 'sock' in locals():
			sock.close()
			print("Socket closed.")
   
if __name__ == "__main__":
	test_pcaps()
	# start_server()