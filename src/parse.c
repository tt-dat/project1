#include <libc.h>
#include <net.h>
#include <inner_parse.h>


// TODO: define struct packet_info to pass to filter() and detect()

// TODO: support packet filter base on packet_name
int parse(unsigned char* packet, size_t size) {
	// initialize buffers for writing
	// set size to 0 without clearing previous content
	header_cursor = header_info;
	dump_cursor = dump_info;

	int status = parse_link_frame(packet, size);

	// remember to end string
	*header_cursor = *dump_cursor = '\0';

	// TODO: change to filter() after completing that feature
	if (status == 0) {
		//display();
	}

	return status;
}




