import datetime
from filelock import FileLock

class LogItem:
    def __init__(self, timestamp, domain_name, resolution_mode, ip, resolution_step, response_or_referral, rtt, cache_status, res):
        self.timestamp = timestamp
        self.domain_name = domain_name
        self.resolution_mode = resolution_mode # Can be "Cache", "Recursive", "Iterative"
        self.ip = ip
        self.resolution_step = resolution_step # e.g., "Cache", "Root", "TLD", "Authoritative"
        self.response_or_referral = response_or_referral # "Response" or "Referral" or "Cname"
        self.rtt = rtt
        self.cache_status = cache_status # None if not a cache lookup, else Hit or Miss
        self.res = res
        
    def to_dict(self):
        return {
			"timestamp": self.timestamp,
			"domain_name": self.domain_name,
			"resolution_mode": self.resolution_mode,
			"ip": self.ip,
			"resolution_step": self.resolution_step,
			"rtt": self.rtt,
			"cache_status": self.cache_status, 
            "result": self.res
		}
        
    def __repr__(self):
        return f"[{self.timestamp}] Domain: {self.domain_name}, Mode: {self.resolution_mode}, IP: {self.ip}, Step: {self.resolution_step}, Result Type: {self.response_or_referral}, Time Taken: {self.rtt}ms, Cache: {self.cache_status}, Result: {self.res}"

    def append_to_file(self, filename):
        with FileLock(filename + ".lock"):
            with open(filename, 'a') as f:
                f.write(repr(self) + '\n')

class ResolutionLog:
    def __init__(self):
        self.steps = 0
        self.total_resolution_time = None
        self.resolution_start_time = None
        self.resolution_end_time = None
        self.status = None
        self.sent_bytes = 0

    def step(self, packet_size):
        self.steps += 1
        self.sent_bytes += packet_size

    def start_resolution(self):
        self.resolution_start_time = datetime.datetime.now()

    def end_resolution(self, status):
        self.resolution_end_time = datetime.datetime.now()
        if self.resolution_start_time is not None:
            self.total_resolution_time = (self.resolution_end_time - self.resolution_start_time).total_seconds()
        self.status = status

    def __repr__(self):
        return f"[{datetime.datetime.now()}] Resolution Complete - Status: {self.status} - Total Time: {self.total_resolution_time}s - Number of DNS Servers Visited: {self.steps} - Total Bytes Sent: {self.sent_bytes} bytes"
    
    def append_to_file(self, filename):
        with open(filename, 'a') as f:
            f.write(repr(self) + '\n')
