# Mini Vulnerability Scanner

A lightweight Python script built for my Thiranex Internship evaluation. This tool functions as a basic security assessment utility to evaluate local infrastructure health via network auditing techniques.

## ✨ Features
- **TCP Port Scanning**: Enumerates foundational network ports (SSH, FTP, HTTP, etc.) using Python's native `socket` interface.
- **Banner Grabbing**: Probes responsive ports to capture service signatures and identify software distribution versions.
- **Policy/Weakness Reporting**: Automatically generates an assessment summary highlighting open insecure protocols (like unencrypted Telnet) or outdated version headers.

## ⚙️ Safe Operation & Usage
This script is engineered strictly for authorized local loopback audits. 

1. Execute the file using your command shell:
   ```bash
   python scanner.py

## Usage

```bash
python3 main.py
```
