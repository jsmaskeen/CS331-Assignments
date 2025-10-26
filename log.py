import datetime
import dpkt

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

    def append_to_file(self, filename):
        with open(filename, 'a') as f:
            f.write(repr(self) + '\n')

class ResolutionLog:
    def __init__(self):
        self.steps = 0
        self.total_resolution_time = None
        self.resolution_start_time = None
        self.resolution_end_time = None
        self.status = None
        
    def step(self, log_item):
        self.steps += 1

    def start_resolution(self):
        self.resolution_start_time = datetime.datetime.now()

    def end_resolution(self):
        self.resolution_end_time = datetime.datetime.now()
        if self.resolution_start_time is not None:
            self.total_resolution_time = self.resolution_end_time - self.resolution_start_time
    
    def set_status(self, status):
        self.status = status
    
    def __repr__(self):
        return f"{datetime.datetime.now()} - Resolution Complete - Status: {self.status} - Total Time: {self.total_resolution_time}s - Steps: {self.steps}"
    
    def append_to_file(self, filename):
        with open(filename, 'a') as f:
            f.write(repr(self) + '\n')
