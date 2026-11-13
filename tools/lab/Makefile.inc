# Virtual lab targets (INF-03). Add `include tools/lab/Makefile.inc` to the root Makefile.
LAB := tools/lab/lab.sh

.PHONY: lab-up lab-up-trex lab-provision lab-test lab-status lab-down lab-purge lab-ssh lab-check

lab-up:           ## define networks, create VMs (client, appliance, server), wait for SSH
	$(LAB) up

lab-up-trex:      ## same as lab-up plus a TRex traffic-generator VM on lan+wan
	$(LAB) up --with-trex

lab-provision:    ## install VPP (dataplane/out/*.deb or fd.io repo) and configure the appliance
	$(LAB) provision

lab-test:         ## end-to-end smoke test (ping, iperf3, NAT sessions)
	$(LAB) test

lab-status:
	$(LAB) status

lab-ssh:          ## usage: make lab-ssh VM=appliance
	$(LAB) ssh $(VM)

lab-down:         ## destroy and undefine VMs (keeps disks and networks)
	$(LAB) down

lab-purge:        ## destroy VMs, networks, disks and seeds (keeps base image cache)
	$(LAB) down --purge

lab-check:        ## static checks for lab + perf scripts (no VMs needed)
	bash -n tools/lab/lab.sh tools/lab/smoke-test.sh tools/lab/provision/appliance.sh
	python3 -m py_compile tests/perf/run_ndr.py tests/perf/ingest_results.py tests/perf/trex/stl_udp_bidir.py tests/perf/trex/astf_http_churn.py
	command -v shellcheck >/dev/null && shellcheck -x tools/lab/*.sh tools/lab/provision/*.sh || true
