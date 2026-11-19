"""Regenerate the sample PCAPs in tests/fixtures/ (issue #6).

Usage: python scripts/make_fixtures.py

All traffic is synthetic (documentation/private addresses) with fixed timestamps,
so the output is reproducible and contains no real network data.
"""

from pathlib import Path

from scapy.all import (
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    IP,
    TCP,
    UDP,
    Dot11,
    Dot11Beacon,
    Dot11Elt,
    Ether,
    RadioTap,
    wrpcap,
)

FIXTURES = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
BASE_TIME = 1_760_000_000.0  # fixed epoch so regenerated files are identical

CLIENT_MAC, ROUTER_MAC, ATTACKER_MAC = "02:00:00:00:00:10", "02:00:00:00:00:01", "02:00:00:00:00:66"
CLIENT_IP, ROUTER_IP, SERVER_IP = "192.168.1.10", "192.168.1.1", "93.184.216.34"


def stamp(packets: list, step: float = 0.01) -> list:
    for i, pkt in enumerate(packets):
        pkt.time = BASE_TIME + i * step
    return packets


def http_dns() -> list:
    """DNS lookup followed by a complete HTTP GET over TCP."""
    eth_out = Ether(src=CLIENT_MAC, dst=ROUTER_MAC)
    eth_in = Ether(src=ROUTER_MAC, dst=CLIENT_MAC)
    request = (b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: pps-fixture\r\n\r\n")
    body = b"<html><body>PPS fixture</body></html>"
    response = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: "
                + str(len(body)).encode() + b"\r\n\r\n" + body)
    c_seq, s_seq, sport = 1000, 5000, 49152
    out = lambda **kw: eth_out / IP(src=CLIENT_IP, dst=SERVER_IP) / TCP(sport=sport, dport=80, **kw)
    back = lambda **kw: eth_in / IP(src=SERVER_IP, dst=CLIENT_IP) / TCP(sport=80, dport=sport, **kw)
    return stamp([
        eth_out / IP(src=CLIENT_IP, dst=ROUTER_IP) / UDP(sport=53000, dport=53)
        / DNS(id=1, rd=1, qd=DNSQR(qname="example.com")),
        eth_in / IP(src=ROUTER_IP, dst=CLIENT_IP) / UDP(sport=53, dport=53000)
        / DNS(id=1, qr=1, aa=0, rd=1, ra=1, qd=DNSQR(qname="example.com"),
              an=DNSRR(rrname="example.com", ttl=300, rdata=SERVER_IP)),
        out(flags="S", seq=c_seq),
        back(flags="SA", seq=s_seq, ack=c_seq + 1),
        out(flags="A", seq=c_seq + 1, ack=s_seq + 1),
        out(flags="PA", seq=c_seq + 1, ack=s_seq + 1) / request,
        back(flags="A", seq=s_seq + 1, ack=c_seq + 1 + len(request)),
        back(flags="PA", seq=s_seq + 1, ack=c_seq + 1 + len(request)) / response,
        out(flags="A", seq=c_seq + 1 + len(request), ack=s_seq + 1 + len(response)),
        out(flags="FA", seq=c_seq + 1 + len(request), ack=s_seq + 1 + len(response)),
        back(flags="FA", seq=s_seq + 1 + len(response), ack=c_seq + 2 + len(request)),
        out(flags="A", seq=c_seq + 2 + len(request), ack=s_seq + 2 + len(response)),
    ])


def arp_spoof() -> list:
    """Router's real ARP reply, then an attacker repeatedly claiming the router's IP."""
    def reply(mac: str) -> Ether:
        return (Ether(src=mac, dst=CLIENT_MAC)
                / ARP(op=2, hwsrc=mac, psrc=ROUTER_IP, hwdst=CLIENT_MAC, pdst=CLIENT_IP))

    return stamp([
        Ether(src=CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, hwsrc=CLIENT_MAC, psrc=CLIENT_IP, pdst=ROUTER_IP),
        reply(ROUTER_MAC),
        *[reply(ATTACKER_MAC) for _ in range(5)],
    ], step=1.0)


def evil_twin_beacons() -> list:
    """802.11 beacons for one SSID from the expected BSSID and from an unexpected one."""
    def beacon(bssid: str, channel: int) -> RadioTap:
        return (RadioTap()
                / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=bssid, addr3=bssid)
                / Dot11Beacon(cap="ESS+privacy")
                / Dot11Elt(ID="SSID", info=b"PES-Campus")
                / Dot11Elt(ID="DSset", info=bytes([channel])))

    return stamp([beacon("02:aa:00:00:00:01", 6) if i % 2 == 0 else beacon("02:bb:00:00:00:99", 11)
                  for i in range(10)], step=0.1)


def sql_injection() -> list:
    """One keep-alive HTTP connection carrying 60 SQL-injection probes (Zeek's threshold is 50)."""
    attacker_ip, web_ip, web_mac = "192.168.1.66", "192.168.1.20", "02:00:00:00:00:20"
    c_seq, s_seq, sport = 1000, 9000, 41000
    out = lambda **kw: (Ether(src=ATTACKER_MAC, dst=web_mac) / IP(src=attacker_ip, dst=web_ip)
                        / TCP(sport=sport, dport=80, **kw))
    back = lambda **kw: (Ether(src=web_mac, dst=ATTACKER_MAC) / IP(src=web_ip, dst=attacker_ip)
                         / TCP(sport=80, dport=sport, **kw))
    body = b"<html>Not found</html>"
    response = b"HTTP/1.1 404 Not Found\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
    packets = [out(flags="S", seq=c_seq), back(flags="SA", seq=s_seq, ack=c_seq + 1),
               out(flags="A", seq=c_seq + 1, ack=s_seq + 1)]
    c_seq, s_seq = c_seq + 1, s_seq + 1
    for i in range(60):
        request = (f"GET /products.php?id={i}'%20OR%20'1'='1'%20--%20 HTTP/1.1\r\n"
                   "Host: shop.local\r\nUser-Agent: pps-fixture\r\n\r\n").encode()
        packets.append(out(flags="PA", seq=c_seq, ack=s_seq) / request)
        c_seq += len(request)
        packets.append(back(flags="PA", seq=s_seq, ack=c_seq) / response)
        s_seq += len(response)
    packets += [out(flags="FA", seq=c_seq, ack=s_seq), back(flags="FA", seq=s_seq, ack=c_seq + 1),
                out(flags="A", seq=c_seq + 1, ack=s_seq + 1)]
    return stamp(packets, step=0.02)


def traffic_spike() -> list:
    """A host sends 2 DNS queries every 10 s for 3 minutes, then 60 in one 10 s interval."""
    host, resolver = "192.168.1.30", "192.168.1.1"

    def query(i: int, t: float):
        pkt = (Ether(src="02:00:00:00:00:30", dst=ROUTER_MAC) / IP(src=host, dst=resolver)
               / UDP(sport=50000 + i % 1000, dport=53) / DNS(id=i, rd=1, qd=DNSQR(qname=f"host{i}.lan")))
        pkt.time = BASE_TIME + t
        return pkt

    packets = [query(i, interval * 10 + (i % 2) * 4) for interval in range(18) for i in
               (interval * 2, interval * 2 + 1)]
    packets += [query(100 + i, 180 + i * 0.15) for i in range(60)]
    return packets


def main() -> None:
    FIXTURES.mkdir(parents=True, exist_ok=True)
    for name, packets in {
        "http_dns.pcap": http_dns(),
        "arp_spoof.pcap": arp_spoof(),
        "evil_twin_beacons.pcap": evil_twin_beacons(),
        "sql_injection.pcap": sql_injection(),
        "traffic_spike.pcap": traffic_spike(),
    }.items():
        wrpcap(str(FIXTURES / name), packets)
        print(f"wrote {name} ({len(packets)} packets)")


if __name__ == "__main__":
    main()
