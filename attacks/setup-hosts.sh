#!/bin/bash
# Gives the 3 Alpine hosts their data-plane IPs + installs test tools.
# Also gives A-R a LAN (eth2) so the attacker can CAPTURE traffic
# (instead of only blackholing it into Null0).
# Run from WSL after: containerlab deploy -t topology/lab.clab.yml
L=clab-projet-bgp
docker exec $L-H-V ip link show eth1 >/dev/null 2>&1 || { echo "eth1 missing: lab links are gone (WSL restarted?). Redeploy with: containerlab deploy -t topology/lab.clab.yml --reconfigure"; exit 1; }

# tools first (hosts still have internet through eth0 / Docker mgmt network)
for h in H-V H-A H-C; do
  docker exec $L-$h apk add -q --no-progress tcpdump iperf3 >/dev/null 2>&1 || echo "apk failed on $h (no internet?)"
done

# Victim host: the "real" service at 198.51.100.10
docker exec $L-H-V sh -c "ip addr add 198.51.100.10/24 dev eth1 2>/dev/null; ip route replace 203.0.113.0/24 via 198.51.100.1; ip route replace 192.0.2.0/24 via 198.51.100.1"

# Client / observer host
docker exec $L-H-C sh -c "ip addr add 203.0.113.10/24 dev eth1 2>/dev/null; ip route replace 198.51.100.0/24 via 203.0.113.1; ip route replace 192.0.2.0/24 via 203.0.113.1"

# Attacker LAN: A-R eth2 = 198.51.100.1/25, H-A impersonates the victim IP 198.51.100.10
docker exec $L-A-R vtysh -c "conf t" -c "interface eth2" -c "ip address 198.51.100.1/25"
docker exec $L-H-A sh -c "ip addr add 198.51.100.10/25 dev eth1 2>/dev/null; ip route replace 203.0.113.0/24 via 198.51.100.1; ip route replace 192.0.2.0/24 via 198.51.100.1"

echo "hosts ready: H-V=198.51.100.10/24  H-A=198.51.100.10/25 (fake victim)  H-C=203.0.113.10/24"
