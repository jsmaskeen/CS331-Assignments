TOPO=topology.py

.PHONY= run

a:
	sudo python3 $(TOPO) a
b:
	sudo python3 $(TOPO) b
c:
	sudo python3 $(TOPO) c
	
d_no_cache:
	sudo python3 $(TOPO) d_no_cache

d_cache:
	sudo python3 $(TOPO) d_cache
	
d_plots_cache:
	sudo python3 $(TOPO) d_plots_cache

d_plots_no_cache:
	sudo python3 $(TOPO) d_plots_no_cache

e:
	sudo python3 $(TOPO) e

run:
	sudo python3 $(TOPO)
