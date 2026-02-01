#!/usr/bin/env python3
"""
Simple HTTP server that logs requests to access.log in Apache Common Log Format.
Run: python web-server.py
Access: http://localhost:8000
"""

import os
import time
from http.server import HTTPServer, SimpleHTTPRequestHandler
from datetime import datetime

LOG_FILE = "access.log"

class LoggingHTTPRequestHandler(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        """Override to log in Apache Common Log Format"""
        # Apache CLF: 127.0.0.1 - - [04/Dec/2025:15:30:00 +0800] "GET /index.html HTTP/1.1" 200 1234
        timestamp = datetime.now().strftime("%d/%b/%Y:%H:%M:%S +0800")
        log_entry = f'{self.client_address[0]} - - [{timestamp}] "{self.requestline}" {self.code} {self.wfile.tell()}\n'
        
        # Write to access.log
        with open(LOG_FILE, "a") as f:
            f.write(log_entry)
        
        # Also print to console
        print(log_entry.strip())

if __name__ == "__main__":
    # Ensure access.log exists
    if not os.path.exists(LOG_FILE):
        open(LOG_FILE, "w").close()
        print(f"Created {LOG_FILE}")
    
    server_address = ("", 8000)
    httpd = HTTPServer(server_address, LoggingHTTPRequestHandler)
    print("Starting web server on http://localhost:8000")
    print(f"Access logs will be written to: {os.path.abspath(LOG_FILE)}")
    print("Press Ctrl+C to stop")
    
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped")
        httpd.server_close()
