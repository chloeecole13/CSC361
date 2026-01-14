CSC 361 Assignment 1 – WebTester
Author: Chloe Cole
Student ID: V01033470

Description:
This program implements a simple web tool (WebTester.py) that connects to a given
web server, sends HTTP requests, and extracts information about:
1. HTTP/2 support
2. Cookies (name, expiry, domain if available)
3. Whether the page is password-protected (401 Unauthorized)

How to Run:
    Run with:
    python3 WebTester.py <URL>
    Example:
    python3 WebTester.py https://www.uvic.ca/

Dependencies:
- Python 3 (installed on linux.csc.uvic.ca)
- No external libraries used (only Python standard libraries: socket, ssl, sys)

Template for a readme.txt file: ChatGPT