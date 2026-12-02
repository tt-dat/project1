#include <libc.h>
#include <net.h>
#include <usage.h>
#include <init_socket.h>
#include <sniff.h>

#define NOBODY 65534

/* TODO: * implement argument passing and help * output redirection with flag -o (use freopen)
 */

void help_exit();

int main(int argc, char *argv[]) {

	// too few arguments
	if (argc <= 1) { 
		fprintf(stderr, "Too few arguments\n");
		fprintf(stderr, "Usage: scatch <subcommand> [flag]\n");
		help_exit();
	}

	// show help if argv[] include -h flag
	for (int i = 1; i < argc; ++i) {
		if (!strcmp(argv[i], "-h")) {
			usage();
			return 0;
		}
	}

	char* subcommand = argv[1];
	// parse flag for CATCH subcommand
	if (!strcmp(subcommand, "catch")) {
		int arg_idx = 2;

		while (arg_idx < argc) {
			char* flag = argv[arg_idx++]; // get flag
										
			// flag is in the form "-%c"
			if (flag[0] != '-' || flag[1] == 0) {
				fprintf(stderr, "Unknown flag: %s\n\n", flag);
				help_exit();
			}

			switch (flag[1]) {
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

				default:
					fprintf(stderr, "Unknown flag: %s\n\n", flag);
					help_exit();
			}

		}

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

	} else if (!strcmp(subcommand, "scan")) {

	} else {
		fprintf(stderr, "Unknown subcommand: %s\n");
		help_exit();
	}

}

void help_exit() {
	fprintf(stderr, "Run with -h for more information\n\n");
	exit(1);
}
