from collections import defaultdict

class DNSCache:
	def __init__(self, size_limit=None):
		self.cache = {}
		self.frequencies = defaultdict(int)
		self.size_limit = size_limit

	def get(self, domain_name):
		if domain_name.endswith('.'):
			domain_name = domain_name[:-1]
		
		if self.cache.get(domain_name.lower()):
			self.frequencies[domain_name.lower()] += 1
			return self.cache[domain_name.lower()], True
		
		domain_name = domain_name.lower().split('.')

		for i in range(1, len(domain_name)):
			suffix = '.'.join(domain_name[i:])
			if suffix in self.cache:
				self.frequencies[suffix] += 1
				return self.cache[suffix], False

		return None, False

	def set(self, domain_suff, ip):
		if domain_suff.endswith('.'):
			domain_suff = domain_suff[:-1]
		
		domain_suff = domain_suff.lower()
		
		if self.size_limit and len(self.cache) >= self.size_limit and domain_suff not in self.cache:
			lfu_key = min(self.frequencies.keys(), key=self.frequencies.get)
			del self.cache[lfu_key]
			del self.frequencies[lfu_key]
		
		self.cache[domain_suff] = ip
		self.frequencies[domain_suff] += 1
