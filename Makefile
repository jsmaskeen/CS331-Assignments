TOPO=topology.py

.PHONY= run

a:
	sudo python3 $(TOPO) a
b:
	sudo python3 $(TOPO) b
c:
	sudo python3 $(TOPO) c

run:
	sudo python3 $(TOPO)
