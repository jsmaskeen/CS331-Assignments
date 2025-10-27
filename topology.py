from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import OVSSwitch, OVSController
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.clean import cleanup
import subprocess
import sys
import time
from mininet.term import cleanUpScreens,makeTerm

class PartA_Topology(Topo):
    def build(self):
        # Hosts
        h1 = self.addHost('h1', ip='10.0.0.1/24')
        h2 = self.addHost('h2', ip='10.0.0.2/24')
        h3 = self.addHost('h3', ip='10.0.0.3/24')
        h4 = self.addHost('h4', ip='10.0.0.4/24')
        dns_reslv = self.addHost('dnsReslvr', ip='10.0.0.5/24')

        # Switches
        s1 = self.addSwitch('s1')
        s2 = self.addSwitch('s2')
        s3 = self.addSwitch('s3')
        s4 = self.addSwitch('s4')

        # Host links
        self.addLink(h1, s1, bw=100, delay='2ms')
        self.addLink(h2, s2, bw=100, delay='2ms')
        self.addLink(h3, s3, bw=100, delay='2ms')
        self.addLink(h4, s4, bw=100, delay='2ms')

        # Inter-switch links
        self.addLink(s1, s2, bw=100, delay='5ms')
        self.addLink(s2, s3, bw=100, delay='8ms')
        self.addLink(s3, s4, bw=100, delay='10ms')

        # dns_reslv resolver link
        self.addLink(s2, dns_reslv, bw=100, delay='1ms')

def change_dnsresovler_to_custom(net):
    print("Adding 10.0.0.5 nameserver as resolver for each host.\n")
    for host in net.hosts:
            host.cmd(f'echo "nameserver 10.0.0.5" > /etc/resolv.conf')
            

def ping_google_ip(net:Mininet):
    hosts = [i for i in net.hosts if (('dnsReslvr' not in i.name) and ('nat' not in i.name) )]
    for i in hosts:
        out = i.cmd('ping -c 1 142.250.192.46')
        print(f"{i.name} pinging 142.250.192.46 (google.com)\n{out}")
        
def dig_google(net:Mininet):
    hosts = [i for i in net.hosts if (('dnsReslvr' not in i.name) and ('nat' not in i.name) )]
    for i in hosts:
        out = i.cmd('dig +noall +answer www.google.com A')
        if out == '':
            print("Failed Resolution")
        else:
            print(f"{i.name} dig +noall +answer www.google.com A\n{out}")

def run_a(net:Mininet):
    net.pingFull()
    ping_google_ip(net)

def run_b(net:Mininet,custom_res=False,without_cache=False):
    cleanUpScreens()
    for host in [i for i in net.hosts if (('dnsReslvr' not in i.name) and ('nat' not in i.name) )]:
        idx = host.name[1]
        if not custom_res:
            net.terms += makeTerm( host, 'host',cmd=f"""bash -c 'sudo resolvectl flush-caches;echo "Without cache";sudo python3 part_B.py host_pcaps/PCAP_{idx}_H{idx}.pcap results/systemd/without_cache/H{idx};echo "With cache";sudo python3 part_B.py host_pcaps/PCAP_{idx}_H{idx}.pcap results/systemd/with_cache/H{idx}; exec bash'""")
        else:
            if without_cache:
                net.terms += makeTerm( host, 'host',cmd=f"""bash -c 'echo "Without resolver cache";sudo python3 part_B.py host_pcaps/PCAP_{idx}_H{idx}.pcap results/custom_resolver/without_cache/H{idx}; exec bash'""")
            else:
                net.terms+= makeTerm(host,'host',cmd=f"""bash -c 'echo "With resolver cache";sudo python3 part_B.py host_pcaps/PCAP_{idx}_H{idx}.pcap results/custom_resolver/with_cache/H{idx};echo "With resolver cache 2nd time";sudo python3 part_B.py host_pcaps/PCAP_{idx}_H{idx}.pcap results/custom_resolver/with_cache/2nd_H{idx}; exec bash'""")


def run_e(net:Mininet):
    cleanUpScreens()
    for host in [i for i in net.hosts if (('dnsReslvr' not in i.name) and ('nat' not in i.name) )]:
        idx = host.name[1]
        net.terms+= makeTerm(host,'host',cmd=f"""bash -c 'echo "With iterative resolver cache";sudo python3 part_B.py host_pcaps/PCAP_{idx}_H{idx}.pcap results/custom_resolver/iterative/with_cache/H{idx};echo "With iterative resolver cache 2nd time";sudo python3 part_B.py host_pcaps/PCAP_{idx}_H{idx}.pcap results/custom_resolver/iterative/with_cache/2nd_H{idx}; exec bash'""")

def run_plots_for_h1(net:Mininet,without_cache=False):
    cleanUpScreens()
    h1 = net.getNodeByName('h1')
    if without_cache:
        net.terms += makeTerm( h1, 'host',cmd=f"""bash -c 'echo "Without resolver cache";sudo python3 part_D.py host_pcaps/PCAP_1_H1.pcap results/custom_resolver/h1_nocache ; exec bash'""")
    else:
        net.terms+= makeTerm(h1,'host',cmd=f"""bash -c 'echo "With resolver cache";sudo python3 part_D.py host_pcaps/PCAP_1_H1.pcap results/custom_resolver/h1_cache_1st ;echo "With resolver cache 2nd time";sudo python3 part_D.py host_pcaps/PCAP_1_H1.pcap results/custom_resolver/h1_cahce_2nd; exec bash'""")

     
def run(a=False,b=False,c=False,d=False,without_cache=False,plot_for_h1=False,e=False):
    topo = PartA_Topology()
    net = Mininet(topo=topo, link=TCLink, switch=OVSSwitch, controller=OVSController)
    net.addNAT(connect=net.getNodeByName('s2')).configDefault() # https://github.com/mininet/mininet/blob/master/examples/nat.py
    net.start()

    print("Adding default host resolver for each host.")
    # print("Copying default host resolver file to each host.")
    for host in net.hosts:
        # host.cmd('cp /etc/resolv.conf /etc/resolv.conf')
        if host.name!= 'nat0':
            host.cmd('echo "nameserver 10.0.0.6" > /etc/resolv.conf')
            host.cmd('python3 -m pip install dpkt --break-system-packages')
        if host.name == 'dnsReslvr':
            host.cmd('python3 -m pip install filelock --break-system-packages')
        if host.name == 'h1':
            host.cmd('python3 -m pip install prettytable --break-system-packages')
        
    print("\nNetwork setup complete. Hosts:")
    for host in net.hosts:
        print(f"{host.name}: {host.IP()}")

    print()
    if a:
        run_a(net)
    if b:
        run_b(net)
    if c:
        change_dnsresovler_to_custom(net)
        cleanUpScreens()
        net.terms+= makeTerm(net.get('dnsReslvr'),'host',cmd="bash -c 'sudo python3 trivial_dns_forwarder.py; exec bash'")
        time.sleep(1)
        dig_google(net)
    if d:
        change_dnsresovler_to_custom(net)
        cleanUpScreens()                                                                         # --use-cache
        if not without_cache:
            if plot_for_h1:
                net.terms+= makeTerm(net.get('dnsReslvr'),'host',cmd="""bash -c 'sudo python3 dns_resolver.py --just-show-steps-bytes --use-cache; exec bash'""")
                time.sleep(1)
                run_plots_for_h1(net,without_cache=False)
            else:
                net.terms+= makeTerm(net.get('dnsReslvr'),'host',cmd="""bash -c 'sudo python3 dns_resolver.py --use-cache --log-file "DNS_resolver_cache.log"; exec bash'""")
                time.sleep(1)
                run_b(net,custom_res=True,without_cache=False)
        else:
            if plot_for_h1:
                net.terms+= makeTerm(net.get('dnsReslvr'),'host',cmd="""bash -c 'sudo python3 dns_resolver.py --just-show-steps-bytes; exec bash'""")
                time.sleep(1)
                run_plots_for_h1(net,without_cache=True)
            else:
                net.terms+= makeTerm(net.get('dnsReslvr'),'host',cmd="""bash -c 'sudo python3 dns_resolver.py --log-file "DNS_resolver_no_cache.log"; exec bash'""")
                time.sleep(1)
                run_b(net,custom_res=True,without_cache=True)
    if e:
        change_dnsresovler_to_custom(net)
        cleanUpScreens()
        net.terms+= makeTerm(net.get('dnsReslvr'),'host',cmd="""bash -c 'sudo python3 dns_resolver.py --use-cache --not-recdir; exec bash'""")
        time.sleep(1)
        run_e(net)
        
    CLI(net)
    net.stop()
    subprocess.run('sudo systemctl restart systemd-resolved'.split(' '))


if __name__ == '__main__':
    cleanup()
    setLogLevel('info')
    if len(sys.argv) == 2:
        part = sys.argv[1]
        match part:
            case 'a':
                run(a=True)
            case 'b':
                run(b=True)
            case 'c':
                run(c=True)
            case 'd_no_cache':
                run(d=True,without_cache=True)
            case 'd_cache':
                run(d=True,without_cache=False)
            case 'd_plots_cache':
                run(d=True,plot_for_h1=True,without_cache=False)
            case 'd_plots_no_cache':
                run(d=True,plot_for_h1=True,without_cache=True)
            case 'e':
                run(e=True)
            case '_':
                run()
    else:
        run()
