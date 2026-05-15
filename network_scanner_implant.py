#!/usr/bin/env python3
import socket
import struct
import threading
import time
import json
import queue
import netifaces
import random
from netaddr import IPNetwork

# SKIP 172* CONSTANT
SKIP_172 = False

# --- DHCP CONSTANTS ---
DHCP_CLIENT_PORT = 68
DHCP_SERVER_PORT = 67
DHCP_OP_REQUEST = 1
DHCP_OP_REPLY = 2
DHCP_MAGIC_COOKIE = b'\x63\x82\x53\x63'

# DHCP Options
OPT_DHCP_MESSAGE_TYPE = 53
OPT_ROUTER = 3
OPT_END = 255

def build_dhcp_discover(xid, mac_bytes):
    """
    Forges a raw DHCP Discover packet.
    """
    # 1. Header (236 bytes)
    # op (1=BOOTREQUEST), htype (1=Ethernet), hlen (6), hops (0)
    # xid (Transaction ID), secs (0), flags (0x8000=Broadcast)
    # ciaddr, yiaddr, siaddr, giaddr (all 0.0.0.0 for discover)
    # chaddr (Client MAC + 10 bytes padding)
    # sname (64 bytes padding), file (128 bytes padding)
    
    header = struct.pack(
        '!BBB B I H H I I I I 16s 64s 128s',
        DHCP_OP_REQUEST, 1, 6, 0,
        xid, 0, 0x8000,
        0, 0, 0, 0,
        mac_bytes + b'\x00'*10, # chaddr (16 bytes total)
        b'\x00'*64,             # sname
        b'\x00'*128             # file
    )

    # 2. Options
    # Magic Cookie
    options = DHCP_MAGIC_COOKIE
    
    # Option 53: DHCP Message Type = DHCPDISCOVER (1)
    options += struct.pack('!BB B', OPT_DHCP_MESSAGE_TYPE, 1, 1)
    
    # Option 55: Parameter Request List (Request Router, Subnet, DNS)
    # We really only care about Router (3)
    options += struct.pack('!BB BB', 55, 2, 1, 3) 
    
    # Option 255: End
    options += struct.pack('!B', OPT_END)

    return header + options

def parse_dhcp_offer(data, xid):
    """
    Parses a DHCP packet and looks for the Router IP (Option 3).
    Returns the Router IP string or None.
    """
    # Sanity checks
    if len(data) < 240: return None
    
    # Unpack XID to ensure this is the reply to OUR request
    resp_xid = struct.unpack('!I', data[4:8])[0]
    if resp_xid != xid: return None

    # Skip to Options (Fixed header is 240 bytes: 236 header + 4 magic cookie)
    # Note: Sometimes the cookie is at 236.
    try:
        # Check magic cookie
        if data[236:240] != DHCP_MAGIC_COOKIE: return None
        
        # Start parsing options at index 240
        cursor = 240
        while cursor < len(data):
            opt_code = data[cursor]
            if opt_code == OPT_END: break
            if opt_code == 0: # Pad
                cursor += 1
                continue
                
            opt_len = data[cursor+1]
            opt_val = data[cursor+2 : cursor+2+opt_len]
            
            # Found Router Option?
            if opt_code == OPT_ROUTER:
                # Router IPs are 4 bytes. Usually the first one is the default gateway.
                if len(opt_val) >= 4:
                    router_ip = socket.inet_ntoa(opt_val[:4])
                    return router_ip
            
            cursor += 2 + opt_len
            
    except Exception as e:
        return None
        
    return None

def dhcp_listener(sock, xid, routers_list, stop_event):
    """
    Thread 2: Listens for packets.
    """
    sock.settimeout(1.0)
    while not stop_event.is_set():
        try:
            data, addr = sock.recvfrom(4096)
            # Check if it's a DHCP packet
            found_router = parse_dhcp_offer(data, xid)
            if found_router:
                if found_router not in routers_list:
                    routers_list.append(found_router)
                # We found it, but we keep listening briefly just in case of multiple gateways
        except socket.timeout:
            continue
        except Exception:
            pass

def dhcp_sender(sock, packet):
    """
    Thread 1: Sends the forged packet.
    """
    # Send to broadcast address
    try:
        dest = ('255.255.255.255', DHCP_SERVER_PORT)
        sock.sendto(packet, dest)
    except Exception as e:
        pass

def find_routers(my_mac_address_str):
    """
    Main controller for the DHCP scan.
    """
    # 1. Convert MAC string (e.g., "00:11:22...") to bytes
    mac_bytes = bytes.fromhex(my_mac_address_str.replace(':', ''))
    
    # 2. Generate random Transaction ID
    xid = random.randint(0, 0xFFFFFFFF)
    
    # 3. Build Packet
    packet = build_dhcp_discover(xid, mac_bytes)
    
    # 4. Setup Socket
    # We use a standard UDP socket, but enable Broadcast and Reuse Address
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        # Bind to port 68 (DHCP Client)
        sock.bind(('0.0.0.0', DHCP_CLIENT_PORT))
    except Exception:
        # If binding fails, another DHCP client is running.
        # We can try to send anyway without binding fixed port (passive),
        # but replies usually go to 68.
        return []

    found_routers = []
    stop_event = threading.Event()
    
    # 5. Start Listener Thread
    t_recv = threading.Thread(target=dhcp_listener, args=(sock, xid, found_routers, stop_event))
    t_recv.start()
    
    # 6. Start Sender Thread (Send 3 times to be safe)
    # We don't strictly need a thread for sending if it's just 3 packets, 
    # but the prompt asks for "a thread for forging & sending".
    def sender_wrapper():
        for _ in range(3):
            dhcp_sender(sock, packet)
            time.sleep(1)

    t_send = threading.Thread(target=sender_wrapper)
    t_send.start()
    
    # Wait for sender to finish
    t_send.join()
    
    # Wait a bit more for replies
    time.sleep(2)
    
    # Cleanup
    stop_event.set()
    t_recv.join()
    sock.close()
    
    return found_routers

# --- Configuration ---
# Filter for Packets
ETH_P_ARP = 0x0806

# Scan ALL ports
TARGET_PORTS = range(1, 65536)

# Threads to run in parallel per host scan
THREAD_COUNT = 100

# Timeouts
ARP_TIMEOUT = 2
SOCKET_TIMEOUT = 0.1  # Fast timeout for local LAN

# Global results dictionary
final_results = {"machines": {}}
print_lock = threading.Lock()

def debug(msg):
    """Thread-safe debug printing."""
    with print_lock:
        print(f"[DEBUG] {msg}")

# --- Network Helper Functions ---

def get_mac_bytes(mac_str):
    #Convets Mac address string to bytes
    return bytes.fromhex(mac_str.replace(':', ''))

def format_mac(mac_bytes):
    #Converts bytes to Mac address string
    return ":".join("{:02x}".format(b) for b in mac_bytes)

def get_interfaces_info():
    #Returns list of dictionaries cointaing interface details.
    #Skips localhost
    interfaces = []
    for iface in netifaces.interfaces():
        if iface == 'lo':
            continue

        try:
            addrs = netifaces.ifaddresses(iface)
            if netifaces.AF_INET not in addrs or netifaces.AF_LINK not in addrs:
                continue

            ip_info = addrs[netifaces.AF_INET][0]
            mac_info = addrs[netifaces.AF_LINK][0]

            interfaces.append({
                "name": iface,
                "ip": ip_info['addr'],
                "netmask": ip_info['netmask'],
                "mac": mac_info['addr']
            })
        except ValueError:
            pass # Handle interfaces that might not have full info
    return interfaces

# --- ARP Scanning (Raw Sockets) ---

def craft_arp_request(src_mac_str, src_ip_str, target_ip_str):
    #Building Ethernet + ARP Packet
    eth_dest = b'\xff\xff\xff\xff\xff\xff'
    eth_src = get_mac_bytes(src_mac_str)
    eth_proto = struct.pack("!H", 0x0806)
    eth_header = eth_dest + eth_src + eth_proto

    arp_hw_type = struct.pack("!H", 1)
    arp_proto_type = struct.pack("!H", 0x0800)
    arp_hw_len = struct.pack("!B", 6)
    arp_proto_len = struct.pack("!B", 4)
    arp_op = struct.pack("!H", 1)

    sender_mac = eth_src
    sender_ip = socket.inet_aton(src_ip_str)
    target_mac = b'\x00\x00\x00\x00\x00\x00'
    target_ip = socket.inet_aton(target_ip_str)

    arp_packet = (
        arp_hw_type + arp_proto_type + arp_hw_len + arp_proto_len + arp_op +
        sender_mac + sender_ip + target_mac + target_ip
    )
    return eth_header + arp_packet

def arp_listen(sock, target_ips, found_hosts, stop_event):
    #Listens for ARP replies on raw socket
    start_time = time.time()
    while not stop_event.is_set():
        try:
            sock.settimeout(0.5)
            packet, _ = sock.recvfrom(65535)

            #Parse Ethernet Header (14 bytes)
            eth_header = packet[:14]
            eth_type = struct.unpack("!H", eth_header[12:14])[0]

            if eth_type != 0x0806: continue

            arp_header = packet[14:42]
            arp_data = struct.unpack("!HHBBH6s4s6s4s", arp_header)

            op_code = arp_data[4]
            sender_mac = format_mac(arp_data[5])
            sender_ip = socket.inet_ntoa(arp_data[6])

            if op_code == 2: # Reply
                if sender_ip in target_ips:
                    found_hosts[sender_ip] = sender_mac
        except socket.timeout:
            continue
        except Exception as e:
            debug(f"Error in listener: {e}")  # Changed from printf to debug
            continue

def run_arp_scan(iface_data):
    debug(f"Starting ARP scan on {iface_data['name']} ({iface_data['ip']})")
    found_hosts = {}

    # Calculate Network Range
    try:
        cidr = IPNetwork(f"{iface_data['ip']}/{iface_data['netmask']}")
        target_ips = [str(ip) for ip in cidr if str(ip) != "0.0.0.0"]
    except:
        return {}

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
        sock.bind((iface_data['name'], 0))
        sock.settimeout(0.5)
    except PermissionError:
        print("Error: Root privileges required for raw sockets.")
        return {}

    stop_event = threading.Event()
    listener_thread = threading.Thread(target=arp_listen, args=(sock, target_ips, found_hosts, stop_event))
    listener_thread.start()

    # Send Requests
    for t_ip in target_ips:
        if t_ip == iface_data['ip']: continue
        pkt = craft_arp_request(iface_data['mac'], iface_data['ip'], t_ip)
        try:
            sock.send(pkt)
            time.sleep(0.001) # Small sleep to prevent buffer overflow
        except OSError:
            pass

    time.sleep(ARP_TIMEOUT)
    stop_event.set()
    listener_thread.join()
    sock.close()

    found_hosts[iface_data['ip']] = iface_data['mac']
    debug(f"ARP Scan finished. Found {len(found_hosts)} hosts.")
    return found_hosts

# --- Service Identification & Port Scan ---

def identify_service(ip, port):
    """
    Robustly identifies the service on a given IP:Port.
    Opens fresh sockets for each probe to ensure reliability.
    """
    
    # --- PHASE 1: PASSIVE LISTENING (Chatty Protocols) ---
    # SSH, FTP, and Telnet usually speak first.
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.5)
        s.connect((ip, port))
        
        try:
            banner = s.recv(1024)
            
            # 1. SSH Check
            if b"SSH-" in banner:
                s.close()
                return "ssh"
            
            # 2. Telnet Check (Look for IAC bytes 0xFF)
            if banner.startswith(b"\xff"):
                s.close()
                return "telnet"
                
            # 3. FTP Check (Look for "220" status code)
            banner_str = banner.decode('utf-8', errors='ignore').lower()
            if banner_str.strip().startswith("220") and "ftp" in banner_str:
                s.close()
                return "ftp"
                
            # If we got data but didn't recognize it, it's a chatty "other" service.
            if len(banner) > 0:
                s.close()
                return "other"
                
        except socket.timeout:
            # No data received? It's a "Shy" protocol (HTTP, Echo). 
            # We must close and try Active Probes.
            pass
            
        s.close()
        
    except:
        # If connection failed entirely, we can't identify it.
        return "other"

    # --- PHASE 2: ACTIVE HTTP PROBE ---
    # Service didn't speak first. Let's try speaking HTTP to it.
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.5)
        s.connect((ip, port))
        
        # Send a standard HTTP GET
        s.send(b"GET / HTTP/1.0\r\n\r\n")
        
        response = s.recv(1024)
        response_str = response.decode('utf-8', errors='ignore').lower()
        
        if "http/" in response_str or "html" in response_str:
            s.close()
            return "http"
            
        s.close()
    except:
        pass

    # --- PHASE 3: ACTIVE ECHO PROBE ---
    # Requirement: Send a string and see if it comes back.
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.5)
        s.connect((ip, port))
        
        probe_msg = b"HACS408_CHECK"
        s.send(probe_msg)
        
        response = s.recv(1024)
        
        if response == probe_msg:
            s.close()
            return "echo"
            
        s.close()
    except:
        pass

    # If it was open but didn't match any specific signatures:
    return "other"

def port_scan_worker(ip, port_queue, open_ports_dict):
    """
    Worker thread: Checks if port is open, then calls identify_service.
    """
    while True:
        try:
            port = port_queue.get(timeout=1)
        except queue.Empty:
            return

        try:
            # 1. Quick Check: Is the port open?
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(SOCKET_TIMEOUT)
            result = s.connect_ex((ip, port))
            
            # --- BONUS FIX: Handle TCP Simultaneous Open ---
            is_self_connect = False
            if result == 0:
                try:
                    # If the OS assigned us a Source Port that matches the Target Port,
                    # this is a self-connection artifact (Simultaneous Open).
                    if s.getsockname()[1] == port:
                        is_self_connect = True
                except:
                    pass
            # -----------------------------------------------

            s.close() # Close immediately. identify_service will reopen if needed.

            # Only proceed if open AND NOT a self-connect artifact
            if result == 0 and not is_self_connect:
                
                # 2. Port is open! Now we identify.
                service = identify_service(ip, port)

                with print_lock:
                    open_ports_dict[str(port)] = service
        except:
            pass
        finally:
            port_queue.task_done()

def scan_host_full(ip, mac, results_dict):
    debug(f"Scanning ports for {ip}...")

    open_ports = {}
    port_queue = queue.Queue()

    # Fill Queue
    for p in TARGET_PORTS:
        port_queue.put(p)

    # Start Threads
    threads = []
    for _ in range(THREAD_COUNT):
        t = threading.Thread(target=port_scan_worker, args=(ip, port_queue, open_ports))
        t.start()
        threads.append(t)

    # Wait for completion
    port_queue.join()
    for t in threads:
        t.join()

    results_dict[ip] = {
        "mac": mac,
        "tcp": open_ports
    }
    debug(f"Finished {ip}. Found {len(open_ports)} open ports.")

# --- Main Logic ---

def main():
    debug("Implant started. Scanning ALL ports (1-65535).")

    # Ensure random is imported at the top of your file
    # import random 

    interfaces = get_interfaces_info()

    # CHANGE 1: Initialize the top-level structure to match the screenshot
    final_results = {
        "routers": {},
        "machines": {}
    }

    for iface in interfaces:
        if_name = iface['name']
        my_ip = iface['ip']
        my_mac = iface['mac']

        # Dictionary to hold machines found on THIS interface
        host_results = {}

        debug("Not skipping 172* Network. Set skip_172 constant to true if you'd prefer to skip it.")
        if SKIP_172 and my_ip.startswith("172."):
            debug(f"Interface {if_name} ({my_ip}) is on 172.x network.")
            debug("Adding self to report, but SKIPPING port scan.")

            # Just add self and stop
            host_results[my_ip] = {
                "mac": my_mac,
                "tcp": {} 
            }
            final_results['machines'][if_name] = host_results

        else:
            # --- TARGET NETWORK LOGIC (Scan Everything Else) ---
            debug(f"Interface {if_name} ({my_ip}) is a Target Network.")
            debug("Starting full discovery...")

            # 1. ARP Discovery
            active_hosts = run_arp_scan(iface)

            # 2. Add Self
            active_hosts[my_ip] = my_mac

            # 3. Port Scan everyone found
            for ip, mac in active_hosts.items():
                scan_host_full(ip, mac, host_results)

            # Save the machine results for this interface
            final_results['machines'][if_name] = host_results

            # 4. BONUS: Router Discovery
            debug(f"Starting DHCP Router Discovery on {if_name}...")
            routers = find_routers(my_mac)
            
            if routers:
                final_results['routers'][if_name] = {"ipv4": routers[0]}
                debug(f"Found routers: {routers}")
            else:
                debug("No routers found via DHCP.")

    # Output JSON
    with open('results.json', 'w') as f:
        json.dump(final_results, f, indent=4)

    debug("Scan complete. Saved to results.json")

if __name__ == "__main__":
    main()