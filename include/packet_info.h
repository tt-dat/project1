#include <stdint.h>

// define protocols' number
#define INVALID_P 0
#define ETHERNET_P 1
#define IPV4_P 16
#define IPV6_P 17
#define TCP_P 32
#define UDP_P 33
#define ALL_P 34


#define URG 0 
#define ACK 1
#define PSH 2
#define RST 3
#define SYN 4
#define FIN 5



// keep minimal, separate this with header_info and dump_info
// Detection Engine only need this info, Filter need all to display to monitor
struct packet_info {
	uint64_t protos;
	uint32_t src_ip, dst_ip;	// in Network Byte Order
	unsigned char tcp_flags;
};

extern struct packet_info pack_info;


