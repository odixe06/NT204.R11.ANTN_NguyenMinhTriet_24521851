"""Tạo PCAP cho TC01 với hai truy vấn DNS tổng hợp."""

from datetime import UTC, datetime
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

OUTPUT = Path(__file__).with_name("input.pcap")
START_TIME = datetime(2026, 11, 15, tzinfo=UTC).timestamp()


def main() -> None:
    packets = []
    for number in range(2):
        packet = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.0.2.1", dst="198.51.100.53", id=number + 1)
            / UDP(sport=53000, dport=53)
            / DNS(id=0x4101 + number, rd=1, qd=DNSQR(qname="example.test.", qtype="A"))
        )
        packet.time = START_TIME + number * 0.5
        packets.append(packet)
    wrpcap(str(OUTPUT), packets)
    print(f"Wrote {len(packets)} DNS queries to {OUTPUT.name}")


if __name__ == "__main__":
    main()
