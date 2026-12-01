"""Tạo PCAP cho TC06 với hai truy vấn DNS từ hai IP nguồn khác nhau."""

from datetime import UTC, datetime
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

OUTPUT = Path(__file__).with_name("input.pcap")
SOURCES = ("192.0.2.1", "192.0.2.2")
DESTINATION = "198.51.100.53"
START_TIME = datetime(2026, 11, 15, tzinfo=UTC).timestamp()
INTERVAL = 0.5


def main() -> None:
    packets = []
    for index, source in enumerate(SOURCES):
        packet = (
            Ether(src=f"02:00:00:00:00:{index + 1:02x}", dst="02:00:00:00:00:53")
            / IP(src=source, dst=DESTINATION, id=index + 1)
            / UDP(sport=53000, dport=53)
            / DNS(id=0x4601 + index, rd=1, qd=DNSQR(qname="example.test.", qtype="A"))
        )
        packet.time = START_TIME + index * INTERVAL
        packets.append(packet)
    wrpcap(str(OUTPUT), packets)
    print(f"Wrote {len(packets)} DNS queries from distinct sources to {OUTPUT.name}")


if __name__ == "__main__":
    main()
