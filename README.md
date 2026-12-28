## Scatch is a command-line tool that can filter packets and listen for port scans in real-time.

It supports filtering packet by protocols such as IP, UDP, TCP... and by IPv4 Adress, and sniffing TCP SYN/FIN/NULL/XMAS  scan.  

It is only available in Linux because the use of Linux Network Socket

## Usage: `scatch <SUBCOMMAND> [flag]`

SUBCOMMAND: catch | scan

CATCH: Sniff Packet and Detect Port Scan
`-p <protocol>`	Filter packet by `<protocol>` <br>
`-a <IPv4>`	Filter packet by `<IPv4>` address <br>
`-o <ofile>` Write output to `<ofile>` instead of stdout <br>

SCAN:

## Installation
- Download the source from Git server:  <br>
    `git clone https://github.com/tt-dat/project1`

- Add the source root directory, build with: <br>
    `make` 

## Directory structure
. <br>
├─ readme.md             <br>
├─ makefile            % To build from source <br>
├─ engineering_log.md  % Log trade-offs, hard-learned lessons     <br>
├─ src                  <br>
├─ include              <br>

