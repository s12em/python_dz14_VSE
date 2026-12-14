"""Count packets and cleartext HTTP/1 start lines in local capture files."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re

import dpkt

REQUEST = re.compile(rb"^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE) \S+ HTTP/1\.[01]$")
RESPONSE = re.compile(rb"^HTTP/1\.[01] ([1-5]\d{2})(?: |$)")


def summarize(path):
    methods = Counter()
    statuses = Counter()
    packets = 0
    captured_bytes = 0
    with path.open("rb") as file:
        capture = dpkt.pcap.Reader(file)
        decoders = {
            dpkt.pcap.DLT_NULL: dpkt.loopback.Loopback,
            dpkt.pcap.DLT_EN10MB: dpkt.ethernet.Ethernet,
        }
        decoder = decoders.get(capture.datalink())
        if decoder is None:
            raise ValueError(f"{path.name}: unsupported link type {capture.datalink()}")

        for _, frame in capture:
            packets += 1
            captured_bytes += len(frame)
            try:
                ip = decoder(frame).data
            except dpkt.UnpackError:
                continue
            if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
                continue
            if not isinstance(ip.data, dpkt.tcp.TCP):
                continue
            line = ip.data.data.split(b"\r\n", 1)[0]
            request = REQUEST.fullmatch(line)
            if request:
                methods[request.group(1).decode("ascii")] += 1
            response = RESPONSE.match(line)
            if response:
                statuses[response.group(1).decode("ascii")] += 1

    return {
        "file": path.name,
        "packets": packets,
        "captured_bytes": captured_bytes,
        "http_methods": dict(sorted(methods.items())),
        "http_statuses": dict(sorted(statuses.items())),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("captures", nargs="+", type=Path)
    args = parser.parse_args()
    print(json.dumps([summarize(path) for path in args.captures], indent=2))


if __name__ == "__main__":
    main()
