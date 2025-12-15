#include "pcap_parser.hpp"
#include <iostream>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/ether.h>
#include <cstring>

PcapParser::PcapParser() : pcap_handle_(nullptr), stats_{} {}

PcapParser::~PcapParser() {
    if (pcap_handle_) {
        pcap_close(pcap_handle_);
    }
}

bool PcapParser::parse(const std::string& filename, const FilterParams& filters) {
    char errbuf[PCAP_ERRBUF_SIZE];
    filters_ = filters;
    
    pcap_handle_ = pcap_open_offline(filename.c_str(), errbuf);
    if (!pcap_handle_) {
        std::cerr << "Ошибка открытия файла: " << errbuf << std::endl;
        return false;
    }

    if (pcap_datalink(pcap_handle_) != DLT_EN10MB) {
        std::cerr << "Поддерживаются только Ethernet-фреймы" << std::endl;
        return false;
    }
    
    if (pcap_loop(pcap_handle_, 0, packetHandler, reinterpret_cast<unsigned char*>(this)) < 0) {
        std::cerr << "Ошибка при обработке пакетов: " << pcap_geterr(pcap_handle_) << std::endl;
        return false;
    }
    
    return true;
}

void PcapParser::packetHandler(unsigned char *userData, const pcap_pkthdr* pkthdr, const unsigned char* packet) {
    PcapParser* parser = reinterpret_cast<PcapParser*>(userData);
    parser->stats_.total_packets++;
    
    if (parsePacket(packet, pkthdr->caplen, parser->filters_, parser->stats_)) {
        parser->stats_.tcp_packets++;
    }
}

bool PcapParser::parsePacket(const unsigned char* packet, uint32_t caplen, const FilterParams& filters, PacketStats& stats) {
    //Минимальный размер Ethernet + IP заголовков
    if (caplen < sizeof(ether_addr) + sizeof(ip)) {
        return false;
    }
    
    //Пропускаем Ethernet заголовок
    const unsigned char* ip_packet = packet + sizeof(ether_header);
    uint32_t ip_header_len = caplen - sizeof(ether_header);
    

    const ip* ip_header = reinterpret_cast<const ip*>(ip_packet);
    // Проверяем, что это IP пакет
    if (ip_header->ip_v != 4) {
        return false;
    }
    
    uint32_t ip_hlen = ip_header->ip_hl * 4;
    if (ip_hlen < sizeof(ip)) {
        return false;
    }
    
    // Проверяем, что это TCP
    if (ip_header->ip_p != IPPROTO_TCP) {
        return false;
    }
    
    // Проверяем, что есть достаточно данных для TCP заголовка
    if (ip_header_len < ip_hlen + sizeof(tcphdr)) {
        return false;
    }
    
    const tcphdr* tcp_header = reinterpret_cast<const tcphdr*>(ip_packet + ip_hlen);
    
    char src_addr[INET_ADDRSTRLEN];
    char dst_addr[INET_ADDRSTRLEN];
    
    inet_ntop(AF_INET, &(ip_header->ip_src), src_addr, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &(ip_header->ip_dst), dst_addr, INET_ADDRSTRLEN);
    
    uint16_t src_port = ntohs(tcp_header->th_sport);
    uint16_t dst_port = ntohs(tcp_header->th_dport);
    
    if (matchesFilters(filters, src_addr, dst_addr, src_port, dst_port)) {
        stats.filtered_tcp_packets++;
        return true;
    }
    
    return true; // Это TCP пакет, но не прошел фильтрацию
}

//Проверяем фильтры
bool PcapParser::matchesFilters(const FilterParams& filters, const std::string& pkt_src_addr, 
                                const std::string& pkt_dst_addr, uint16_t pkt_src_port, uint16_t pkt_dst_port) {

    if (filters.has_src_addr() && pkt_src_addr != filters.src_addr) {
        return false;
    }
    
    if (filters.has_dst_addr() && pkt_dst_addr != filters.dst_addr) {
        return false;
    }
    
    if (filters.has_src_port() && pkt_src_port != filters.src_port) {
        return false;
    }
    
    if (filters.has_dst_port() && pkt_dst_port != filters.dst_port) {
        return false;
    }
    
    return true;
}
