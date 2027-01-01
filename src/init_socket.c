#include <net.h>
#include <libc.h>
#include <main.h>


/* 
 * This function will create a PACKET_SOCKET to capture all Link-layer packets
 * Bind this socket to a Network Interface
 * Turn on Promiscuous mode to sniff all packets include that has different
 * address from host (with Ethernet connection, Wi-Fi packet will be discarded automatically by driver)
 */
int init_socket() {

	// CREATE PACKET SOCKET
	// socket_type: SOCK_RAW to include Link-layer header
	// ETH_P_ALL match all protocol
	int packet_socket = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if (packet_socket == -1) { 
		perror("Create socket fail");
		exit(1);
	}


	/* struct sockaddr_ll {
	* 	unsigned short  sll_family;		
	* 	__be16      sll_protocol;
	* 	int     sll_ifindex;
	* 	unsigned short  sll_hatype;
	* 	unsigned char   sll_pkttype;
	* 	unsigned char   sll_halen;
	* 	unsigned char   sll_addr[8];
	* };
	*/

	// BIND this socket with an interface
	struct sockaddr_ll s_addr;
	memset(&s_addr, 0, sizeof(s_addr));		// initialize before use
	s_addr.sll_family = AF_PACKET;			// same as packet_socket
	s_addr.sll_protocol = htons(ETH_P_ALL); // capture all packet from link-layer
	// network_interface from main.h
	s_addr.sll_ifindex = if_nametoindex(network_interface);	// get interface
	socklen_t addrlen = sizeof(struct sockaddr_ll);
	
	int bind_status = bind(packet_socket, (const struct sockaddr*)&s_addr, addrlen);
	if (bind_status == -1) { 
		perror("Bind fail"); 
		exit(1);
	}
	

	// structure to be passed as argument to PACKET_ADD_MEMBERSHIP option
	struct packet_mreq pk_mr;
	memset(&pk_mr, 0, sizeof(pk_mr));
	pk_mr.mr_ifindex = if_nametoindex(NETWORK_INTERFACE);
	pk_mr.mr_type = PACKET_MR_PROMISC; //turn on Promiscuous mode
	socklen_t optlen = sizeof(struct packet_mreq);

									  
	// SET OPTION for socket
	// Setsockopt will make kernel turn off Promiscuous automatically 
	// after close the socket
	// ioctl not
	
	/*  Prototype: int setsockopt(int socket, int level, int option_name,
           const void *option_value, socklen_t option_len);

		Argument:
			socket
			level	// at what protocol level should option resides
		
	*/

	// Reference: man 7 packet, man 7 setsockopt
	int set_status = setsockopt(packet_socket, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &pk_mr, optlen);
	if (set_status == -1) {
		perror("Cannot' set socket option");
	}

	return packet_socket;

}


