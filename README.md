Brenden Toussant | btoussan@students.kennesaw.edu
Jalani Johnson| jjoh1227@students.kennesaw.edu
Jhon Gordon| jgordo95@students.kennesaw.edu
Jaterien Walker |jwalk412@students.kennesaw.edu

Attack Surface Management (ASM) – SP108 Green
Project Overview
Our Attack Surface Management (ASM) application was created to help users identify potential security risks within a network. Our application combines Nmap and OpenVAS into one graphical user interface, allowing users to discover open ports, identify services, view security vulnerabilities, and compare scan results over time.
How to Run the Application
Requirements
Python 3
Tkinter
Paramiko
Access to an Ubuntu VM
Nmap installed on the VM
OpenVAS (Greenbone) configured on the VM
VPN connection, required to access the VM
Running the Application
Clone or download the GitHub repository.
Open the project folder in your preferred IDE or terminal.
Install Paramiko.
Connect to the VPN.
Run the application from main.py.
Go to the Settings tab.
Enter the Ubuntu VM SSH password, and OpenVAS admin password.
Select Test Connection to verify both connections are successful.
Navigate to the Dashboard and select Run Scan to begin scanning.

Implemented Features

Network Discovery (Nmap)
Scans all 65,535 TCP ports.
Scans the 100 most common UDP ports.
Identifies open TCP and UDP ports.
Identifies services, applications, and software versions when available.
Verifies target connectivity.
Validates target IP addresses.

Vulnerability Assessment (OpenVAS)
Performs vulnerability scans using the Full and Fast configuration.
Targets open ports discovered by Nmap to reduce unnecessary scanning.
Identifies potential security vulnerabilities.
Provides High, Medium, and Low risk classifications.
Displays detailed security findings, severity scores, CVE references, detection information, and recommended solutions when available.

Interactive Dashboard
Displays host connection status.
Displays port, service, and security findings counts.
Provides color-coded risk indicators.
Allows users to search through ports and services.
Displays scan status and OpenVAS progress.
Displays Nmap results while OpenVAS continues scanning.
Allows users to view previous scans.
Clears current results without deleting scan history.

Scan History
Automatically saves scan results using SQLite.
Stores scan dates, target IP addresses, port information, and security findings.
Allows users to retrieve and display previous scans.
Records OpenVAS completion or error status.

Compare Scans
Allows users to compare two saved scans of the same target.
Identifies new, removed, and unchanged ports.
Identifies new, removed, and unchanged security findings when both OpenVAS scans successfully completed.
Allows users to monitor changes in the target’s attack surface over time.

Export Results
Supports CSV and JSON file formats.
Allows users to export individual, multiple, or all saved scans.
Includes network discovery results and security findings.
Provides a scrollable list of saved scans.

Settings
Allows users to enter and update connection information.
Tests SSH and OpenVAS connections.
Hides passwords during entry.
Allows users to permanently delete selected saved scans.

Technologies Used
Python
Tkinter
Nmap
OpenVAS
SQLite
Paramiko
SSH
Ubuntu VM

Current Limitation
The main limitation of our application is the time required to complete OpenVAS scans. Although we made improvements by having OpenVAS focus on the ports discovered by Nmap, vulnerability scans can still take a significant amount of time depending on the number of discovered services, network conditions, and available Ubuntu VM resources.
To help with this limitation, our application displays Nmap results before OpenVAS finishes and provides OpenVAS progress updates throughout the vulnerability scanning process.

NOTE: This application was developed for our senior project and should only be used on the authorized target.

