#include "ipv4.h"
#include "../layer_link/ethernet.h"
#include "../icmp/icmp.h"
#include "../logging.h"

#include <algorithm>
#include <cstring>
#include <vector>
#include <netinet/in.h>

using namespace IPv4;

Protocol::Protocol(const Address &address) : ipAddress(address) {
  icmp_handler = std::make_unique<ICMP::Protocol>(this);
}

void Protocol::handle_packet(const Ethernet::Address &src_mac, const uint8_t *buffer,
                             size_t buffer_len) {
  if (buffer_len < sizeof(Header))
  {
    return;
  }

  const Frame *frame = reinterpret_cast<const Frame *>(buffer);

  log_ip_packet(&frame->hdr.ip_src, &frame->hdr.ip_dst);

  if (!isOwnIpAddress(frame->hdr.ip_dst))
  {
    return;
  }

  if (frame->hdr.ip_p != 1)
  {
    return;
  }

  size_t header_len = frame->hdr.ip_hl * 4;
  
  if (buffer_len < header_len)
  {
    return;
  }

  const uint8_t *payload_ptr = buffer + header_len;
  size_t payload_len = buffer_len - header_len;

  if (icmp_handler)
  {
    icmp_handler->handle_packet(src_mac, frame->hdr.ip_src, frame->hdr.ip_dst, payload_ptr, payload_len);
  }
}

void Protocol::send(const Ethernet::Address &dst_mac, const IPv4::Address &dst_ip,
                    const uint16_t protocol, uint8_t *payload, size_t payload_len) {
  size_t total_len = sizeof(Header) + payload_len;
  std::vector<uint8_t> buffer(total_len);

  Frame *frame = reinterpret_cast<Frame *>(buffer.data());

  frame->hdr.ip_v = 4;
  frame->hdr.ip_hl = 5;
  frame->hdr.ip_tos = 0;
  frame->hdr.ip_len = htons(total_len);
  frame->hdr.ip_id = 0;
  frame->hdr.ip_off = htons(IP_DF);
  frame->hdr.ip_ttl = 64;
  frame->hdr.ip_p = protocol;
  frame->hdr.ip_src = this->ipAddress;
  frame->hdr.ip_dst = dst_ip;
  frame->hdr.ip_sum = 0;

  if (payload && payload_len > 0)
  {
    std::memcpy(frame->payload, payload, payload_len);
  }

  frame->hdr.ip_sum = checksum(&frame->hdr, sizeof(Header));

  log_ip_packet(&this->ipAddress, &dst_ip);

  if (ethernet_handler)
  {
    ethernet_handler->send(dst_mac, Ethernet::TYPE_IP, buffer.data(), total_len);
  }
}
