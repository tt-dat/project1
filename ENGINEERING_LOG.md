# Week 1: Understand the mechanism of Linux Network Stack and capture raw bytes from network card

- Use `Packet Socket` and `SOCK_RAW` socktype to capture all Ethernet packet including header, `Raw Socket` only capture packet at network layer and it decapsulates link-layer header. `Packet Socket` also allow turn on **Promiscuous mode** of network driver

- Use `if_nametoindex()` to not to hardcode network interface

- Turn on Promiscuous mode using `setsockopt()` instead of `ioctl` to auto disable this option when socket is closed

- Program should run with `sudo` because it need `CAP_NET_RAW` capability at user namespace to govern it's network namespace

## Security

After creating Packet Socket need CAP_NET_RAW capability, use setuid() and setgid() to make process non-root (Least Privilege Principle)

# Week 2: Protocol Dissector/Parser

## Function

- In general, compiler will make alignment for struct so that the access to the memory is efficent, `__attribute__ ((__packed__))` in definition of `struct ether_header` tell compiler to preserve the "packed" structure, not to pad additional bit. It ensure that it will comply with the data transmited from network

- Every field in every struct with more than one byte must use `ntohs()`, `ntohl()` to translate Network Byte Order to Host Byte Order before use

## Design
- Use global variable like `header_info` to avoid excessive argument parsing(at the cost of readability at first)

- Each layer chooses implementation of different protocols from field pushed by lower layer(upper level protocol is included in lower level header)

- Each layer removes header and push it's payload(upper layer packet) and upper protocol

- Packet type is updated at each layer, and the last update(highest layer recognized) will be chosen

- Because flow label in IPv6 is 20 bytes, not a multiply of 8, so it is packed into union with version field

- Filter module and Detection module use Network Byte Order address to avoid overhead of translating to Host Byte Order

## Performance

- use **zero-copy** casting by directly cast from captured packets
- Use `snprintf()` to write to temporary buffer to:
    - Decrease I/O operation(compared to `nprintf`, `fnprintf`...)
    - Manipulate the order of the output(what is printed first, next, last...)

## Security

- Use `unsigned char` instead of `char` for proper printing
- only print printable characters, prevent hacker from inserting malicious payload with control characters to manipulate terminal

- never use `strcpy()`, `sprintf()`, only use `memcpy()`, `snprintf()` with **limited size** to avoid **buffer overflow**

- always check payload length to prevent processing and dumping invalid data

## Learn

- The differences of **Declaration** and **Definition**:
    - **Declaration**: only declare variables' name and type, safe to appear multiple times(eg: `int x; int add(int x, int y)`)
    - **Definition**: allocate memory or emit function code(eg: `int x = 5;`), must comply **One Definition Rule(ODR)**

# Week 3: Implement Port Scanner and Scan Detection Mechanism
