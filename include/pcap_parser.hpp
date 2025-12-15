#ifndef PCAP_PARSER_H
#define PCAP_PARSER_H

#include <pcap/pcap.h>
#include <string>

struct FilterParams {
    std::string src_addr;
    std::string dst_addr;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    
    bool has_src_addr() const { return !src_addr.empty(); }
    bool has_dst_addr() const { return !dst_addr.empty(); }
    bool has_src_port() const { return src_port != 0; }
    bool has_dst_port() const { return dst_port != 0; }
};

struct PacketStats {
    uint64_t total_packets = 0;
    uint64_t tcp_packets = 0;
    uint64_t filtered_tcp_packets = 0;
};

class PcapParser {
public:
    PcapParser();
    ~PcapParser();
    
    bool parse(const std::string& filename, const FilterParams& filters);
    const PacketStats& getStats() const { return stats_; }
    
private:
    static void packetHandler(unsigned char *userData, const pcap_pkthdr* pkthdr, const unsigned char* packet);
    static bool parsePacket(const unsigned char* packet, uint32_t caplen, const FilterParams& filters, PacketStats& stats);
    static bool matchesFilters(const FilterParams& filters, const std::string& pkt_src_addr, 
                               const std::string& pkt_dst_addr, uint16_t pkt_src_port, uint16_t pkt_dst_port);
    
    pcap_t* pcap_handle_;
    PacketStats stats_;
    FilterParams filters_;
};

#endif
