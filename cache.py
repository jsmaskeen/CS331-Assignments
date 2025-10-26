class DNSCache:
    def __init__(self):
        self.cache = {}

    def get(self, domain_name):
        if domain_name.endswith('.'):
            domain_name = domain_name[:-1]
        
        if self.cache.get(domain_name.lower()):
            return self.cache[domain_name.lower()], True
        
        domain_name = domain_name.lower().split('.')

        for i in range(1, len(domain_name)):
            suffix = '.'.join(domain_name[i:])
            if suffix in self.cache:
                return self.cache[suffix], False

        return None, False

    def set(self, domain_suff, ip):
        if domain_suff.endswith('.'):
            domain_suff = domain_suff[:-1]
        self.cache[domain_suff.lower()] = ip
