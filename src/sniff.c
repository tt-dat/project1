#include <signal.h>
#include <net.h>
#include <libc.h>
#include <parse.h>
#include <display.h>
#include <parse_buffer.h>
#include <filter.h>

#define PACKET_SIZE ETH_MAX_MTU

size_t total = 0;
size_t drop = 0;
size_t success = 0;
size_t log = 0;


// Terminal the program when encoutering a Ctrl-C
static void catch_sigint(int signal) {

	fprintf(stderr, "\ntotal packet: %d\n", total);
	fprintf(stderr, "dropped packet: %d\n", drop);
	fprintf(stderr, "success packet: %d\n", total - drop);
	fprintf(stderr, "logged packet: %d\n", log);

	free_parse_buffer();
	
	exit(0);
}

/* This function READ RAW BYTES from network card
 * and call parse() to fill information
 * then output the result
 */
void sniff(int packet_socket) {
	signal(SIGINT, catch_sigint);
	
	unsigned char pack[PACKET_SIZE];

	// init parse buffer for use during sniffing
	alloc_parse_buffer();

	while (1) {
		// read packet
		int byte_reads = recv(packet_socket, pack, PACKET_SIZE, 0);
		if (byte_reads < 0) { 
			perror("recv error"); 
			exit(1);
		}
		++total;


		int status = parse(pack, byte_reads);

		if (status == -1) { ++drop; }
		else {
			if (filter() == 0) {
				++log;
				display();
			}

			// detect();
		}

	}

}

