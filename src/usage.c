#include <libc.h>

void usage() {
	fprintf(stderr, "Usage: scatch [flag]\n\n");

	fprintf(stderr, "Sniff Packet and Detect Port Scan\n");
	fprintf(stderr, "-p <protocol>\t Filter packet by <protocol>\n");
	fprintf(stderr, "-a <IPv4>\t Filter packet by <IPv4> address\n");
	fprintf(stderr, "-o <ofile>\t Write output to <ofile> instead of stdout\n\n");

	
}
