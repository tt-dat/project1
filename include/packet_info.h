#include <stdint.h>
#include <net.h>

// define protocols' number
#define INVALID_P 0
#define ETHERNET_P 1
#define IPV4_P 16
#define IPV6_P 17
#define TCP_P 32
#define UDP_P 33
#define ALL_P 34


#define URG 5 
#define ACK 4
#define PSH 3
#define RST 2
#define SYN 1
#define FIN 0



// keep minimal, separate this with header_info and dump_info
// Detection Engine only need this info, Filter need all to display to monitor
struct packet_info {
	uint64_t protos;
	uint32_t src_ip, dst_ip;	// in Network Byte Order
	unsigned char tcp_flags;
};

extern struct packet_info pack_info;


void add_packet_info_proto(unsigned int);

void add_packet_info_addresses(struct iphdr*);

void add_packet_info_flags(struct tcphdr*);

// return 1 if packet include filter protocol, otherwise return 0
int check_include_proto(unsigned int proto);

