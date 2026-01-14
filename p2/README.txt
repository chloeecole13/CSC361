**TCP Traffic Analyzer - README**
Chloe Cole
V01033470

Note:
I have emailed the professor requesting an extension due to a personal matter. The code is currently functional and produces output for all required components, but I am still in the process of refining the following calculations:
- RTT (Round Trip Time) values
- End time calculations - timestamp precision issues for certain connections
- Open connections count - neeeds adjustment for specific connection states

My code still contains commented out sections for debugging and is not optimized or cleaned. 

Usage
bash
python3 tcp_analyzer_attempt1.py sample-capture-file.cap
Input: .cap file containing TCP packet captures
Output: Formatted text to stdout 