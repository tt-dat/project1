#include <libc.h>
#include <parse_buffer.h>
#include <parse_helpers.h>


// different layer's parse logic
int parse_link_frame(unsigned char*, size_t);
int parse_network_datagram(unsigned char*, size_t, uint16_t);
int parse_transport_segment(unsigned char*, size_t, uint16_t);

