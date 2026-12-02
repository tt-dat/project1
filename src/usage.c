#include <libc.h>

void usage() {
	fprintf(stderr, "Usage: scatch <SUBCOMMAND> [flag]\n\n");

	fprintf(stderr, "SUBCOMMAND: catch | scan\n\n");

	fprintf(stderr, "CATCH: Sniff Packet and Detect Port Scan\n");
	fprintf(stderr, "-p <protocol>\t Filter packet by <protocol>\n");
	fprintf(stderr, "-a <IPv4>\t Filter packet by <IPv4> address\n");
	fprintf(stderr, "-o <ofile>\t Write output to <ofile> instead of stdout\n\n");

	fprintf(stderr, "SCAN:\n");
	
}
