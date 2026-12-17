# JMAP - Jude's Network Mapping Tool

JMAP is an interactive Python CLI tool powered by the Nmap engine.

## Features
- Interactive CLI
- Nmap command support
- Service and version detection
- Scan history
- Automatic scan output saving
- XML scan summary
- Export scan results
- Quick scan profiles

## Requirements
- Kali Linux or another Linux distribution
- Python 3
- Nmap

## Installation

sudo apt update
sudo apt install nmap python3 -y

## Usage

python3 jmap.py

Enter an authorized target IP, hostname, or CIDR network.

Example commands:

    -sV -T4 -Pn 192.168.1.1
    -p- 192.168.1.1
    -sC -sV 192.168.1.1

## Disclaimer

For educational purposes and authorized security testing only.
Only scan systems for which you have permission.

## Author

Jude Jacob

GitHub: https://github.com/judejacob1027-hack
