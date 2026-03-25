#include "arp.h"
#include "../layer_link/ethernet.h"
#include "../layer_internet/ipv4.h"
#include "../logging.h"
#include <cstring>
#include <netinet/in.h>

#define ARPPRO_IP 2048

using namespace ARP;

void Protocol::handle_packet(const uint8_t *buffer, size_t buffer_len) {
  if (buffer_len < sizeof(Packet))
  {
    return;
  }

  auto packet = reinterpret_cast<const Packet *>(buffer);

  if (ntohs(packet->hdr.ar_hrd) != ARPHRD_ETHER || ntohs(packet->hdr.ar_pro) != ARPPRO_IP)
  {
    return;
  }

  if (ntohs(packet->hdr.ar_op) == ARPOP_REQUEST)
  {
    log_arp_request(&packet->src_mac, &packet->src_ip, &packet->dst_mac, &packet->dst_ip);

    if (ipv4_handler && ipv4_handler->isOwnIpAddress(packet->dst_ip))
    {
      send(ethernet_handler->mac, packet->dst_ip, packet->src_mac, packet->src_ip);
    }
  }
}

void Protocol::send(const Ethernet::Address &src_mac, const IPv4::Address &src_ip,
                    const Ethernet::Address &dst_mac, const IPv4::Address &dst_ip) {
  Packet packet;
  
  packet.hdr.ar_hrd = htons(ARPHRD_ETHER);
  packet.hdr.ar_pro = htons(ARPPRO_IP);
  packet.hdr.ar_hln = 6;
  packet.hdr.ar_pln = 4;
  packet.hdr.ar_op  = htons(ARPOP_REPLY);

  packet.src_mac = src_mac;
  packet.src_ip  = src_ip;
  packet.dst_mac = dst_mac;
  packet.dst_ip  = dst_ip;

  log_arp_reply(&src_mac, &src_ip, &dst_mac, &dst_ip);

  if (ethernet_handler)
  {
    ethernet_handler->send(dst_mac, Ethernet::TYPE_ARP, reinterpret_cast<uint8_t *>(&packet), sizeof(Packet));
  }
}
