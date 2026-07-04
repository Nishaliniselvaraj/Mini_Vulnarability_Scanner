import socket
import sys
from datetime import datetime

# Dictionary of common ports and their typical services
COMMON_PORTS = {
    21: "FTP (File Transfer Protocol)",
    22: "SSH (Secure Shell)",
    23: "Telnet (Unencrypted Text)",
    25: "SMTP (Email Routing)",
    80: "HTTP (Web Server)",
    110: "POP3 (Email Retrieval)",
    443: "HTTPS (Secure Web Server)",
    3389: "RDP (Remote Desktop)"
}

# A basic database of simulated "outdated/vulnerable" versions for report generation
VULNERABLE_BANNERS = [
    "vsftpd 2.3.4", 
    "Apache/2.2", 
    "OpenSSH_4.3"
]

def scan_target(target_host):
    try:
        # Resolve target hostname to IP address
        target_ip = socket.gethostbyname(target_host)
    except socket.gaierror:
        print(f"\n❌ Error: Could not resolve hostname '{target_host}'.")
        return

    print("-" * 50)
    print(f"🔍 Scanning Target : {target_host} ({target_ip})")
    print(f"📅 Time Started     : {str(datetime.now())}")
    print("-" * 50)

    open_ports = []
    vulnerability_report = []

    # Loop through our dictionary of common ports
    for port, service_name in COMMON_PORTS.items():
        # Create a socket object (AF_INET = IPv4, SOCK_STREAM = TCP)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.0) # Don't wait forever if a port is closed
        
        # Try connecting to the port
        result = s.connect_ex((target_ip, port))
        
        if result == 0:
            print(f"🔓 Port {port} is OPEN ({service_name})")
            open_ports.append(port)
            
            # Attempt Banner Grabbing to identify the software version
            try:
                # Send a minor probe or just look for initial welcome message
                s.sendall(b"Hello\r\n")
                banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
                
                if banner:
                    print(f"   └── 🏷️ Service Banner: {banner}")
                    
                    # Check if the software version matches known weak definitions
                    for vuln in VULNERABLE_BANNERS:
                        if vuln in banner:
                            vulnerability_report.append(
                                f"CRITICAL: Port {port} is running an outdated version ({banner})."
                            )
            except Exception:
                # Many services won't return a banner without specific protocol requests
                pass
                
            # Weak Configuration Warning Example
            if port == 23:
                vulnerability_report.append("WARNING: Telnet (Port 23) is open. This protocol sends data in plaintext. Switch to SSH (Port 22).")
            if port == 80:
                vulnerability_report.append("INFO: HTTP (Port 80) is open. Ensure traffic redirects to HTTPS (Port 443) to secure user data.")
                
        s.close()

    # Generate Summary Report
    print("\n" + "="*50)
    print("📋 VULNERABILITY ASSESSMENT REPORT")
    print("="*50)
    print(f"Total Open Ports Found: {len(open_ports)}")
    
    if vulnerability_report:
        print("\n⚠️ Findings & Weak Configurations Detected:")
        for issue in vulnerability_report:
            print(f"  - {issue}")
    else:
        print("\n✅ No critical outdated banners or default configuration weaknesses detected on scanned ports.")
    print("="*50)

if __name__ == "__main__":
    print("=========================================")
    print("🛡️   MINI VULNERABILITY SCANNER           🛡️")
    print("=========================================\n")
    
    # Prompt user for input. Use 'localhost' or '127.0.0.1' to safely test your own machine.
    target = input("Enter target host or IP to scan (e.g., localhost): ").strip()
    
    if not target:
        target = "localhost"
        
    scan_target(target)