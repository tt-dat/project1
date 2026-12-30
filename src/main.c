#include <libc.h>
#include <net.h>
#include <usage.h>
#include <init_socket.h>
#include <sniff.h>
#include <packet_info.h>

#define NOBODY 65534

unsigned int proto_filter;
unsigned int addr_filter;


void parse_args(int, char**);
int parse_proto(char*);
void help_exit();

int main(int argc, char *argv[]) {


	// default display all protocol and IP address
	proto_filter = ALL_P;
	addr_filter = 0;

	parse_args(argc, argv);

	// Create Packet Socket
	int packet_socket = init_socket();

	// drop privilege
	int g_st = setgid(NOBODY);
	int u_st = setuid(NOBODY);

	if (u_st < 0 || g_st < 0) {
		perror("set id");
		exit(1);
	}

	// begin listening
	sniff(packet_socket);

	// free resource
	fclose(stdout);
	close(packet_socket);



}

void parse_args(int argc, char*argv[]) {
	// show help if argv[] includes -h flag
	for (int i = 1; i < argc; ++i) {
		if (!strcmp(argv[i], "-h")) {
			usage();
			exit(0);
		}
	}

	int arg_idx = 1;

	while (arg_idx < argc) {
		char* flag = argv[arg_idx++]; // get flag

		// flag is in the form "-%c"
		if (flag[0] != '-' || flag[1] == 0) {
			fprintf(stderr, "Unknown flag: %s\n\n", flag);
			help_exit();
		}

		switch (flag[1]) {
			// redirect output file
			case 'o':
				if (arg_idx >= argc) { 
					fprintf(stderr, "<ofile> for -o flag wasn't specified\n\n");
					exit(1);
				}

				char* ofile = argv[arg_idx++];

				// make stdout point to output file
				FILE* fout = freopen(ofile, "w", stdout);
				if (fout == NULL) {
					perror("freopen");
					exit(1);
				}

				break;

			// parse protocol to be displayed 
			case 'p':
				if (arg_idx >= argc) {
					fprintf(stderr, "<protocol> for -p flag wasn't specified\n\n");
					exit(1);
				}

				char* proto_str = argv[arg_idx++];
				int proto_filter = parse_proto(proto_str);
				
				if (proto_filter == INVALID_P) {
					fprintf(stderr, "The specified protocol wasn't recognized\n");
					fprintf(stderr, "Supported protocols: ethernet, ipv4, ipv6, tcp, udp\n");
					exit(1);
				}

				break;

			

			default:
				fprintf(stderr, "Unknown flag: %s\n\n", flag);
				help_exit();
		}
	}
}

unsigned int parse_proto(char* proto_str) {
	size_t len = strlen(proto_str);

	// normalize proto_str to UPPERCASE
	for (size_t i = 0; i < len; ++i) {
		char c = proto_str[i];
		if (c >= 'a' && c <= 'z') {
			proto_str[i] = c - 'a' + 'A';
		}
	}

	if (!strcmp(proto_str, "ALL")) {
		return ALL_P;
	} 
	if (!strcmp(proto_str, "ETHER") || !strcmp(proto_str, "ETHERNET")) {
		return ETHERNET_P;
	}
	if (!strcmp(proto_str, "IP")! || !strcmp(proto_str, "IPV4")) {
		return IPV4_P;
	} 
	if (!strcmp(proto_str, "IPV6")) {
		return IPV6_P;
	} 
	if (!strcmp(proto_str, "TCP")) {
		return TCP_P;
	} 
	if (!strcmp(proto_str, "UDP")) {
		return UDP_P;
	} 

	return INVALID_P;
}


void help_exit() {
	fprintf(stderr, "Run with -h for more information\n\n");
	exit(1);
}
