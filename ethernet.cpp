#include "ethernet.h"
#include "../layer_internet/arp.h"
#include "../layer_internet/ipv4.h"
#include "../logging.h"

#include <cstring>
#include <algorithm>
#include <vector>

using namespace Ethernet;

void Protocol::handle_packet(const uint8_t *buffer, size_t buffer_len) {
  if (buffer_len < sizeof(Frame))
    return;

  auto frame = reinterpret_cast<const Frame *>(buffer);
  log_ethernet_frame(reinterpret_cast<const Address *>(frame->hdr.ether_shost),
                     reinterpret_cast<const Address *>(frame->hdr.ether_dhost));

  uint16_t type = ntohs(frame->hdr.ether_type);

  const uint8_t *payload_ptr = frame->payload;
  size_t payload_len = buffer_len - sizeof(Header);

  if (type == TYPE_IP)
  {
    if (ipv4_handler)
    {
      ipv4_handler->handle_packet(*reinterpret_cast<const Address *>(frame->hdr.ether_shost), 
        payload_ptr, payload_len);
    }
  }
  else if (type == TYPE_ARP)
  {
    if (arp_handler)
    {
      arp_handler->handle_packet(payload_ptr, payload_len);
    }
  }
}

void Protocol::send(const Address &dst, uint16_t ether_type, uint8_t *payload, size_t payload_len) {
  size_t total_len = sizeof(Header) + payload_len;
  std::vector<uint8_t> buffer(total_len);

  auto frame = reinterpret_cast<Frame *>(buffer.data());

  std::memcpy(frame->hdr.ether_dhost, dst.ether_addr_octet, ETH_ALEN);
  std::memcpy(frame->hdr.ether_shost, this->mac.ether_addr_octet, ETH_ALEN);

  frame->hdr.ether_type = htons(ether_type);

  std::memcpy(frame->payload, payload, payload_len);

  log_ethernet_frame(&this->mac, &dst);

  send(buffer.data(), total_len);
}
