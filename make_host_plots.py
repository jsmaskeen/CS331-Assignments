import matplotlib.pyplot as plt
import json
import os

def make_plot(domains,latencies,title,logy=False):
    plt.figure(figsize=(10,6))
    plt.plot(list(range(1,len(domains)+1)),latencies)
    plt.xlabel('domain index')
    plt.ylabel('latency (ms)')
    if logy:
        plt.yscale('log')
        plt.yticks([1, 2, 5, 10, 20, 50, 100, 200])
        plt.ylim(1, 200)
    plt.title(title)
    plt.savefig(f'host_plots/{title}.png')


with_cache_files = [ 'results/systemd/with_cache/'+i for i in os.listdir('results/systemd/with_cache/') if 'fail' not in i]
without_cache_files = [ 'results/systemd/without_cache/'+i for i in os.listdir('results/systemd/without_cache/') if 'fail' not in i]


for file in with_cache_files:
    with open(file) as f:
        data = json.load(f)
    domains = [i[0] for i in data]
    latencies = [i[1] for i in data]
    make_plot(domains,latencies,f'systemd-with_cache-{file[-15:-13]}',logy=True)
    

for file in without_cache_files:
    with open(file) as f:
        data = json.load(f)
    domains = [i[0] for i in data]
    latencies = [i[1] for i in data]
    make_plot(domains,latencies,f'systemd-without_cache-{file[-15:-13]}')