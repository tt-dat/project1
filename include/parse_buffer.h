
extern const unsigned char* packet_name;

// base of the buffers
extern unsigned char *header_info, *dump_info; 

// current write position of buffers
extern unsigned char *header_cursor, *dump_cursor;

void alloc_parse_buffer();
void free_parse_buffer();
