#include "pcap_parser.hpp"
#include <iostream>
#include <string>
#include <cstring>

void printUsage(const char* programName) {
    std::cout << "Использование: " << programName << " <pcap-file> [опции]\n";
    std::cout << "\nОбязательные аргументы:\n";
    std::cout << "pcap-file\n";
    std::cout << "\nОпциональные аргументы фильтрации:\n";
    std::cout << "--srcaddr IP\n";
    std::cout << "--dstaddr IP\n";
    std::cout << "--srcport PORT\n";
    std::cout << "--dstport PORT\n";
    std::cout << "\nПримеры:\n";
    std::cout << programName << " traffic.pcap\n";
    std::cout << programName << " traffic.pcap --srcaddr 192.168.1.1 --dstport 80\n";
    std::cout << programName << " traffic.pcap --srcport 443 --dstaddr 10.0.0.1\n";
}

bool parsePort(const char* str, uint16_t& port) {
    char* endptr;
    long value = strtol(str, &endptr, 10);
    
    if (*endptr != '\0' || value < 1 || value > 65535) {
        return false;
    }
    
    port = static_cast<uint16_t>(value);
    return true;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printUsage(argv[0]);
        return 1;
    }
    
    std::string pcap_file = argv[1];
    
    if (pcap_file == "--help" || pcap_file == "-h") {
        printUsage(argv[0]);
        return 0;
    }
    
    FilterParams filters;
    
    //Парсим опциональные аргументы
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--srcaddr") == 0) {
            if (i + 1 < argc) {
                filters.src_addr = argv[++i];
            } else {
                std::cerr << "Ошибка: --srcaddr требует аргумент\n";
                return 1;
            }
        } else if (strcmp(argv[i], "--dstaddr") == 0) {
            if (i + 1 < argc) {
                filters.dst_addr = argv[++i];
            } else {
                std::cerr << "Ошибка: --dstaddr требует аргумент\n";
                return 1;
            }
        } else if (strcmp(argv[i], "--srcport") == 0) {
            if (i + 1 < argc) {
                if (!parsePort(argv[++i], filters.src_port)) {
                    std::cerr << "Ошибка: неверный номер порта для --srcport\n";
                    return 1;
                }
            } else {
                std::cerr << "Ошибка: --srcport требует аргумент\n";
                return 1;
            }
        } else if (strcmp(argv[i], "--dstport") == 0) {
            if (i + 1 < argc) {
                if (!parsePort(argv[++i], filters.dst_port)) {
                    std::cerr << "Ошибка: неверный номер порта для --dstport\n";
                    return 1;
                }
            } else {
                std::cerr << "Ошибка: --dstport требует аргумент\n";
                return 1;
            }
        } else {
            std::cerr << "Неизвестный аргумент: " << argv[i] << "\n";
            printUsage(argv[0]);
            return 1;
        }
    }
    
    PcapParser parser;
    if (!parser.parse(pcap_file, filters)) {
        return 1;
    }
    
    const PacketStats& stats = parser.getStats();
    std::cout << "\nРезультаты анализа файла: " << pcap_file << "\n";
    std::cout << "========================================\n";
    std::cout << "Общее число пакетов: " << stats.total_packets << "\n";
    std::cout << "Число TCP-пакетов: " << stats.tcp_packets << "\n";
    
    //Выводим информацию о фильтрах
    bool has_filters = filters.has_src_addr() || filters.has_dst_addr() || 
                      filters.has_src_port() || filters.has_dst_port();
    
    if (has_filters) {
        std::cout << "\nПримененные фильтры:\n";
        if (filters.has_src_addr()) {
            std::cout << "  Исходный адрес: " << filters.src_addr << "\n";
        }
        if (filters.has_dst_addr()) {
            std::cout << "  Адрес назначения: " << filters.dst_addr << "\n";
        }
        if (filters.has_src_port()) {
            std::cout << "  Исходный порт: " << filters.src_port << "\n";
        }
        if (filters.has_dst_port()) {
            std::cout << "  Порт назначения: " << filters.dst_port << "\n";
        }
        std::cout << "TCP-пакетов, соответствующих фильтрам: " << stats.filtered_tcp_packets << "\n";
    }
    
    std::cout << "========================================\n";
    
    return 0;
}
