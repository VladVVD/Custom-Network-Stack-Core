# Custom Userspace Network Stack Core (C++)

![C++](https://img.shields.io/badge/Language-C++14-blue.svg)
![Networking](https://img.shields.io/badge/Domain-Low--Level_Networking-green.svg)
![OSI Model](https://img.shields.io/badge/OSI_Layers-L2%20%7C%20L3-orange.svg)

## Overview
This repository contains the core components of a custom userspace network protocol stack written in C++. It demonstrates the manual parsing, construction, and routing of raw network packets directly from memory buffers, bypassing the standard operating system network stack.

## Implemented Protocols

### 1. Link Layer (L2): Ethernet (`ethernet.cpp`)
* Parses incoming raw Ethernet frames.
* Extracts source/destination MAC addresses and inspects the `ether_type` field.
* Acts as a demultiplexer, routing payloads to either the IPv4 or ARP handlers.
* Crafts and encapsulates outbound payloads into valid Ethernet frames.

### 2. Internet Layer (L3): IPv4 (`ipv4.cpp`)
* Parses IPv4 headers, verifying protocol numbers and destination IP addresses.
* Calculates and verifies the IPv4 Header Checksum.
* Routes encapsulated ICMP payloads to the appropriate handler.
* Constructs outbound IPv4 packets with proper TTL, Protocol, and Checksum fields.

### 3. Address Resolution Protocol (`arp.cpp`)
* Processes incoming ARP Requests (`ARPOP_REQUEST`).
* Dynamically generates and transmits ARP Replies (`ARPOP_REPLY`) to resolve IP-to-MAC address mappings.

## Academic Integrity Notice
*This repository contains **only** the core protocol processing logic authored by me. The underlying virtual network interfaces (TUN/TAP), physical transmission loops, and university-provided testbenches have been intentionally omitted to comply with strict academic integrity policies. This code serves as a demonstration of low-level network protocol engineering.*
