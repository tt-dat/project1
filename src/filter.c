#include <main.h>
#include <packet_info.h>

int filter() {

	// current packet didn't contain filter protocol in it's protocol stack
	if (proto_filter != ALL_P && check_include_proto(proto_filter) == 0) {
		return -1;
	}

	// current packet didn't contain filter address
	if (addr_filter != 0 && (pack_info.src_ip != addr_filter || pack_info.dst_ip != addr_filter)) {
		return -1;
	} 

	return 0;
}
