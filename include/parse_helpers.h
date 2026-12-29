#include <parse_buffer.h>

#define MAX_PRINT_SIZE 1600


// wrappers of snprintf

// dump string to dump_info buffer
void dump_string(const char*);

// print header to header_info buffer
void print_header_string(const char*);

// dump payload to dump_info buffer
// use to dislay raw byte
void dump_data(unsigned char*, size_t);
