#!/usr/bin/env python3

import os
import sys
import json
import shlex
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from datetime import datetime

VERSION = "2.0"
BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"
HISTORY_FILE = REPORT_DIR / "history.json"

REPORT_DIR.mkdir(exist_ok=True)

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
WHITE = "\033[97m"
RESET = "\033[0m"

BANNER = r"""
     ██╗███╗   ███╗ █████╗ ██████╗
     ██║████╗ ████║██╔══██╗██╔══██╗
     ██║██╔████╔██║███████║██████╔╝
██   ██║██║╚██╔╝██║██╔══██║██╔═══╝
╚█████╔╝██║     ██║██║  ██║██║
 ╚════╝ ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝

       JUDE'S NETWORK MAPPING TOOL
       NMAP ENGINE INTERFACE
"""

HELP = {
    "-sS": ("TCP SYN Scan", "TCP SYN-based port scan."),
    "-sT": ("TCP Connect Scan", "Uses the operating system connect() call."),
    "-sU": ("UDP Scan", "Scans UDP ports."),
    "-sA": ("TCP ACK Scan", "Examines firewall filtering behavior."),
    "-sW": ("TCP Window Scan", "Uses TCP window responses."),
    "-sM": ("TCP Maimon Scan", "Uses TCP FIN/ACK probes."),
    "-sN": ("TCP NULL Scan", "Sends TCP packets without flags."),
    "-sF": ("TCP FIN Scan", "Uses TCP FIN probes."),
    "-sX": ("TCP Xmas Scan", "Uses FIN, PSH and URG flags."),
    "-sO": ("IP Protocol Scan", "Identifies supported IP protocols."),
    "-sn": ("Host Discovery", "Discovers hosts without port scanning."),
    "-Pn": ("Skip Host Discovery", "Treats targets as online."),
    "-PS": ("TCP SYN Discovery", "Uses TCP SYN probes."),
    "-PA": ("TCP ACK Discovery", "Uses TCP ACK probes."),
    "-PU": ("UDP Discovery", "Uses UDP probes."),
    "-PR": ("ARP Discovery", "Uses ARP requests on local networks."),
    "-PE": ("ICMP Echo Discovery", "Uses ICMP echo requests."),
    "-sV": ("Service Version Detection", "Identifies services and versions."),
    "-O": ("OS Detection", "Attempts operating system identification."),
    "-A": ("Aggressive Detection", "Enables OS, version, default scripts and traceroute."),
    "-sC": ("Default NSE Scripts", "Runs Nmap's default scripts."),
    "-p": ("Port Selection", "Select ports. Example: -p 22,80,443"),
    "-p-": ("All TCP Ports", "Scans TCP ports 1 through 65535."),
    "-F": ("Fast Scan", "Scans fewer commonly used ports."),
    "-r": ("Sequential Scan", "Scans ports sequentially."),
    "-6": ("IPv6 Scan", "Enables IPv6 scanning."),
    "-n": ("Disable DNS", "Disables reverse DNS resolution."),
    "-R": ("Always Resolve DNS", "Always performs DNS resolution."),
    "-T0": ("Paranoid Timing", "Very slow timing template."),
    "-T1": ("Sneaky Timing", "Slow timing template."),
    "-T2": ("Polite Timing", "Reduces scanning speed."),
    "-T3": ("Normal Timing", "Default timing template."),
    "-T4": ("Aggressive Timing", "Faster timing for reliable networks."),
    "-T5": ("Insane Timing", "Very fast; may reduce accuracy."),
    "-oN": ("Normal Output", "Saves normal text output."),
    "-oX": ("XML Output", "Saves XML output."),
    "-oG": ("Grepable Output", "Saves grepable output."),
    "-oA": ("All Output", "Saves normal, XML and grepable output."),
    "--open": ("Open Ports Only", "Shows open or possibly open ports."),
    "--reason": ("Port Reasons", "Shows why a port has its state."),
    "--traceroute": ("Traceroute", "Shows the network route."),
    "--script": ("NSE Scripts", "Selects Nmap scripts or categories."),
    "--script-help": ("NSE Script Help", "Displays NSE script information."),
    "--top-ports": ("Top Ports", "Scans commonly used ports."),
    "--version-light": ("Light Version Detection", "Uses lighter version detection."),
    "--version-all": ("Full Version Detection", "Uses all version probes."),
    "--exclude": ("Exclude Targets", "Excludes specified targets."),
    "-iL": ("Input List", "Reads targets from a file."),
    "-e": ("Network Interface", "Selects a network interface."),
    "-v": ("Verbose", "Displays additional information."),
    "-d": ("Debugging", "Displays debugging information."),
}

PROFILES = {
    "fast": ["-T4", "-F", "-n"],
    "common": ["-sV", "-T4", "--top-ports", "1000", "-n"],
    "full": ["-sS", "-T4", "-p-"],
    "service": ["-sV", "-T4", "-n"],
    "discovery": ["-sn", "-T4"],
}

# Options that consume the next argument.
VALUE_OPTIONS = {
    "-p", "-g", "-e", "-iL", "-oN", "-oX", "-oG", "-oA",
    "-S", "-D", "-sI", "-b", "-M", "-T",
    "--top-ports", "--script", "--script-help", "--exclude",
    "--source-port", "--data-length", "--min-rate", "--max-rate",
    "--scan-delay", "--host-timeout", "--max-retries",
    "--min-hostgroup", "--max-hostgroup", "--min-parallelism",
    "--max-parallelism", "--dns-servers", "--proxies",
    "--stylesheet", "--datadir", "--servicedb", "--versiondb",
    "--reason"
}


def line():
    print("=" * 68)


def clear():
    os.system("clear")


def banner():
    clear()
    print(RED + BANNER + RESET)
    line()
    print(f"  Version       : {VERSION}")
    print("  Engine        : Nmap")
    print("  Interface     : Interactive CLI")
    print("  Status        : Ready")
    line()
    print("  help          - JMAP help")
    print("  help -all     - Complete Nmap help")
    print("  history       - Previous scans")
    print("  profiles      - Available scan profiles")
    print("  exit          - Close JMAP")
    line()


def get_nmap():
    return shutil.which("nmap")


def load_history():
    if not HISTORY_FILE.exists():
        return []
    try:
        return json.loads(HISTORY_FILE.read_text())
    except (OSError, json.JSONDecodeError):
        return []


def save_history(entries):
    HISTORY_FILE.write_text(json.dumps(entries[-100:], indent=2))


def show_history():
    entries = load_history()

    print("\nJMAP SCAN HISTORY")
    line()

    if not entries:
        print("No scan history available.")
        return

    for index, item in enumerate(entries[-20:], 1):
        print(f"{index}. [{item.get('time', 'Unknown')}]")
        print(f"   Target : {item.get('target', '-')}")
        print(f"   Command: {item.get('command', '-')}")
        print(f"   Status : {item.get('status', '-')}")
        if item.get("output"):
            print(f"   Output : {item['output']}")
        print()


def show_profiles():
    print("\nJMAP SCAN PROFILES")
    line()
    descriptions = {
        "fast": "Quick scan of common ports.",
        "common": "Service detection on common ports.",
        "full": "All TCP ports.",
        "service": "Service and version detection.",
        "discovery": "Host discovery without port scanning.",
    }

    for name, args in PROFILES.items():
        print(f"{name:<12} {' '.join(args)}")
        print(f"{'':12} {descriptions[name]}\n")


def show_help():
    print("\nJMAP COMMAND HELP")
    line()

    for option, (name, description) in HELP.items():
        print(f"{option:<20} {name}")
        print(f"{'':20} {description}")

    print("\nJMAP management commands:")
    print("  help -all       Complete installed Nmap help")
    print("  help OPTION    Explanation of an option")
    print("  history        Previous scans")
    print("  profiles       Available scan profiles")
    print("  profile NAME   Run a scan profile")
    print("  export         Show latest saved result")
    print("  clear          Clear terminal")
    print("  exit           Close JMAP")
    line()


def command_help(option):
    if option in HELP:
        name, description = HELP[option]
        print(f"\nOption  : {option}")
        print(f"Name    : {name}")
        print(f"Purpose : {description}")
        print(f"Example : {option} TARGET")
    else:
        print(f"No local explanation for {option}.")
        print("Use help -all for complete Nmap documentation.")


def has_output_option(args):
    return any(
        arg in ("-oN", "-oX", "-oG", "-oA")
        or arg.startswith(("-oN", "-oX", "-oG", "-oA"))
        for arg in args
    )


def has_target(args):
    skip_next = False

    for arg in args:
        if skip_next:
            skip_next = False
            continue

        if arg in VALUE_OPTIONS:
            skip_next = True
            continue

        if arg.startswith("-"):
            continue

        return True

    return False


def summarize_xml(xml_file):
    if not xml_file.exists():
        return

    try:
        root = ET.parse(xml_file).getroot()
        hosts = root.findall("host")

        print("\nJMAP SCAN SUMMARY")
        line()

        for host in hosts:
            address = host.find("address")
            host_ip = address.get("addr") if address is not None else "Unknown"

            print(f"Target: {host_ip}")

            ports = host.findall("./ports/port")
            open_count = 0

            for port in ports:
                state = port.find("state")
                service = port.find("service")

                if state is None:
                    continue

                status = state.get("state", "unknown")
                if status == "open":
                    open_count += 1
                    name = service.get("name", "unknown") if service is not None else "unknown"
                    version = service.get("version", "") if service is not None else ""
                    product = service.get("product", "") if service is not None else ""
                    print(
                        f"  {port.get('portid')}/{port.get('protocol')} "
                        f"{status:<8} {name} {product} {version}".rstrip()
                    )

            print(f"Open ports: {open_count}")

        line()

    except (ET.ParseError, OSError, AttributeError) as error:
        print(f"[JMAP] Could not read XML summary: {error}")


def export_latest():
    entries = load_history()

    for item in reversed(entries):
        prefix = item.get("output")
        if prefix:
            files = [
                str(Path(prefix + suffix))
                for suffix in (".nmap", ".xml", ".gnmap")
                if Path(prefix + suffix).exists()
            ]

            if files:
                print("\nLatest saved scan files:")
                for filename in files:
                    print(" ", filename)
                return

    print("No saved scan results found yet.")


def run_nmap(arguments, selected_target, original_command):
    nmap = get_nmap()

    if not nmap:
        print(RED + "[ERROR] Nmap is not installed." + RESET)
        return

    args = list(arguments)

    # Use the selected target only when the command has no target.
    if not has_target(args):
        args.append(selected_target)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_prefix = REPORT_DIR / f"jmap_{timestamp}"

    # Automatically save results unless the user selected an output option.
    if not has_output_option(args):
        args.extend(["-oA", str(output_prefix)])
        saved_prefix = str(output_prefix)
    else:
        saved_prefix = None

    print("\n" + CYAN + "[JMAP] Starting Nmap..." + RESET)
    line()

    start_time = datetime.now()
    status = "completed"

    try:
        result = subprocess.run([nmap] + args, check=False)
        if result.returncode != 0:
            status = f"exit code {result.returncode}"

    except KeyboardInterrupt:
        status = "interrupted"
        print("\n" + YELLOW + "[JMAP] Scan interrupted by user." + RESET)

    except OSError as error:
        status = "error"
        print(RED + f"[ERROR] {error}" + RESET)

    elapsed = (datetime.now() - start_time).total_seconds()

    print("\n[JMAP] Scan status:", status)
    print(f"[JMAP] Duration: {elapsed:.1f} seconds")

    if saved_prefix:
        xml_file = Path(saved_prefix + ".xml")
        summarize_xml(xml_file)
        print(f"[JMAP] Results saved with prefix: {saved_prefix}")

    entries = load_history()
    entries.append({
        "time": start_time.strftime("%Y-%m-%d %H:%M:%S"),
        "target": selected_target,
        "command": original_command,
        "status": status,
        "duration_seconds": round(elapsed, 1),
        "output": saved_prefix,
    })

    try:
        save_history(entries)
    except OSError as error:
        print(f"[JMAP] Could not save history: {error}")

    line()


def run_help_all():
    subprocess.run([get_nmap(), "--help"], check=False)


def get_target():
    while True:
        target = input("\nTarget IP / Hostname / CIDR: ").strip()

        if not target:
            print(RED + "[ERROR] Target cannot be empty." + RESET)
            continue

        if target.startswith("-"):
            print(RED + "[ERROR] Enter a target, not an option." + RESET)
            continue

        return target


def main():
    if not get_nmap():
        print("Nmap is not installed.")
        print("Install: sudo apt update && sudo apt install nmap")
        return

    banner()
    target = get_target()

    print(GREEN + f"\nTarget selected: {target}" + RESET)
    print("JMAP v2.0 ready. Use only on authorized targets.\n")

    while True:
        try:
            command = input(CYAN + "JMAP > " + RESET).strip()

            if not command:
                continue

            lower = command.lower()

            if lower in ("exit", "quit"):
                print("\nJMAP closed.")
                break

            if lower == "clear":
                banner()
                print("Target:", target)
                continue

            if lower == "help":
                show_help()
                continue

            if lower == "help -all":
                run_help_all()
                continue

            if lower.startswith("help "):
                command_help(command[5:].strip())
                continue

            if lower == "history":
                show_history()
                continue

            if lower == "profiles":
                show_profiles()
                continue

            if lower == "export":
                export_latest()
                continue

            if lower.startswith("profile "):
                name = lower.split(maxsplit=1)[1].strip()

                if name not in PROFILES:
                    print("Unknown profile. Type profiles to see available profiles.")
                    continue

                arguments = PROFILES[name]
                run_nmap(arguments, target, f"profile {name}")
                continue

            try:
                arguments = shlex.split(command)
            except ValueError as error:
                print(RED + f"[ERROR] {error}" + RESET)
                continue

            if not arguments:
                continue

            if arguments[0] in ("--help", "-h"):
                run_help_all()
                continue

            run_nmap(arguments, target, command)

        except KeyboardInterrupt:
            print("\nUse 'exit' to close JMAP.")

        except EOFError:
            print("\nJMAP closed.")
            break


if __name__ == "__main__":
    main()
