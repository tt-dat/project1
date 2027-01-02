#include <net.h>
#include <packet_info.h>

struct packet_info pack_info;

void add_packet_info_proto(unsigned int proto) {
	pack_info.protos |= 1 << proto;
}

// Network Byte Order is used to advoid unnecessary transfomation
// translation is required only when we must display the warning log

void add_packet_info_addresses(struct iphdr* iph) {
	pack_info.src_ip = iph->saddr;
	pack_info.dst_ip = iph->daddr;
};

void add_packet_info_flags(struct tcphdr* tcph) {
	pack_info.tcp_flags = tcph->th_flags; 
}

int check_include_proto(unsigned int proto) {
	return (pack_info.protos | proto) == 1;
}


