# ebpf-wireshark

A command-line packet capture tool for Linux. It attaches two eBPF programs to
the Traffic Control (TC) hooks of one network interface. The ingress hook
observes incoming traffic (RX), and the egress hook observes outgoing traffic
(TX). Both run during each capture.

The programs copy packet bytes into a staging slot indexed by CPU and send
each event to userspace through a BPF ring buffer. The userspace program
prints a summary for each event and can also write a classic PCAP file for
Wireshark or TShark. The capture length is capped at 262144 bytes per packet.

## Build on Debian

Run these commands from the project root:

```bash
sudo apt update
sudo apt install build-essential clang bpftool libbpf-dev linux-libc-dev
export PATH="$PATH:/usr/sbin:/sbin"
make
```

## Capture from Bash

The command accepts an interface name and an optional output path. Use
`ip -brief link` to list local interfaces. For a live summary on the terminal:

```bash
iface=enp0s31f6
sudo ./build/packet-capture "$iface"
```

To save packet bytes as well, pass a new filename. The program opens the file
exclusively and reports an error if it already exists.

```bash
iface=enp0s31f6
output="capture-$(date +%Y%m%d-%H%M%S).pcap"
sudo ./build/packet-capture "$iface" "$output"
```

Press Ctrl+C to finish. The program detaches its filters, reports its missed
capture count on standard error, and closes the file. Packet summaries go
to standard output.

## Capture from Python

Save the example as `capture.py` in the project root. It accepts the same
arguments as the compiled program. It replaces the Python process with the
capture tool so Ctrl+C reaches the tool directly.

```python
import argparse
import os
from pathlib import Path

parser = argparse.ArgumentParser(description="Capture incoming and outgoing packets")
parser.add_argument("interface")
parser.add_argument("output", nargs="?", help="new PCAP file")
args = parser.parse_args()

binary = Path(__file__).resolve().parent / "build" / "packet-capture"
command = [str(binary), args.interface]
if args.output is not None:
    command.append(args.output)

os.execv(binary, command)
```

```bash
sudo python3 capture.py enp0s31f6 "python-$(date +%Y%m%d-%H%M%S).pcap"
```
