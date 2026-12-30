#include <libc.h>
#include <net.h>
#include <inner_parse.h>
#include <packet_info.h>


int parse(unsigned char* packet, size_t size) {
	// initialize buffers for writing
	// set size to 0 without clearing previous content
	header_cursor = header_info;
	dump_cursor = dump_info;

	// initialize packet_info
	memset((void*)&pack_info, 0, sizeof(struct packet_info));

	int status = parse_link_frame(packet, size);

	// remember to end string
	*header_cursor = *dump_cursor = '\0';

	return status;
}




