#include <stdio.h>
#include <parse_buffer.h>

void display() {
	// print packet's infomation to output
	
	printf("%s\n%s\n\n*Data Dump\n%s\n\n\n", packet_name, header_info, dump_info);

}
