import socket
import ssl
import sys
from urllib.parse import urlparse

MAX_REDIRECTS = 5

def parse_url(url):

    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    parsed = urlparse(url)
    host = parsed.hostname

    try:
        socket.gethostbyname(host)
    except socket.gaierror:
        print("Error: Invalid URI")
        sys.exit()

    scheme = probe_scheme(host)

    if parsed.path:
        path = parsed.path
    else:
        path = "/"

    if parsed.port:
        port = parsed.port
    elif scheme == "https":
        port = 443
    else:
        port = 80

    return (host, path, scheme, port)

def probe_scheme(host):
    context = ssl.create_default_context()
    try:
        with context.wrap_socket(socket.socket(socket.AF_INET), server_hostname=host) as s:
            s.settimeout(4)
            s.connect((host, 443))
        return "https"
    except:
        return "http"

def send_http_request(host, port, path, scheme):

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    if scheme == 'https':
        context = ssl.create_default_context()

        s = context.wrap_socket(s, server_hostname=host)
        s.connect((host, port))

    else:
        s.connect((host, port))

    request = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    s.sendall(request.encode())

    response = b""
    while True:
        data = s.recv(10000)
        if not data:
            break
        response += data

    s.close()
    response_text = response.decode(errors="ignore")
    
    return response_text

def parse_response(response):
    parts = response.split("\r\n\r\n", 1)
    headers = parts[0]
    body = parts[1] if len(parts) > 1 else ""
    return headers, body

def get_status_code(headers):
    first_line = headers.split('\r\n')[0]
    parts = first_line.split()
    if len(parts) >= 2:
        try:
            return int(parts[1])
        except ValueError:
            return None
    return None

def get_location_header(headers):
    for line in headers.split('\r\n'):
        if line.lower().startswith('location:'):
            return line.split(':', 1)[1].strip()
    return None

def handle_redirects(initial_url):
    url = initial_url
    redirect_count = 0
    password_protected = False

    host, path, scheme, port = parse_url(url)
    response = send_http_request(host, port, path, scheme)

    headers, body = parse_response(response)
    status_code = get_status_code(headers)

    if status_code == 401:
        password_protected = True
        return response, url, password_protected

    while status_code in [301, 302, 303, 307, 308]:
        location = get_location_header(headers)
        if not location:
            print("Redirect with no Location header")
            return response
        
        url = location

        host, path, scheme, port = parse_url(url)
        response = send_http_request(host, port, path, scheme)

        headers, body = parse_response(response)
        status_code = get_status_code(headers)

        if status_code == 401:
            password_protected = True
            return response, url, password_protected

    return response, url, password_protected

def find_cookies(header):
    cookies = []
    header_lines = header.split('\r\n')
    
    for line in header_lines:
        if line.startswith('Set-Cookie:'):
            cookie_str = line[len('Set-Cookie:'):].strip()
            
            cookie_info = parse_single_cookie(cookie_str)
            cookies.append(cookie_info)
    
    if not cookies:
        return "No cookies found"
    
    output_lines = []
    for cookie in cookies:
        line_parts = [f"cookie name: {cookie['name']}"]
        
        if cookie['expires']:
            line_parts.append(f"expires time: {cookie['expires']}")
        
        if cookie['domain']:
            line_parts.append(f"domain: {cookie['domain']}")
        
        output_lines.append(", ".join(line_parts))
    
    return "\n".join(output_lines)

def parse_single_cookie(cookie_str):
    cookie_info = {
        'name': None,
        'expires': None,
        'domain': None
    }

    parts = cookie_str.split(';')
    
    if parts:
        name_value = parts[0].strip()
        if '=' in name_value:
            cookie_name = name_value.split('=')[0].strip()
            cookie_info['name'] = cookie_name
    
    for i in range(1, len(parts)):
        part = parts[i].strip()
        
        if part.lower().startswith('expires='):
            expires_value = part[len('expires='):].strip()
            cookie_info['expires'] = expires_value

        elif part.lower().startswith('domain='):
            domain_value = part[len('domain='):].strip()
            cookie_info['domain'] = domain_value
    
    return cookie_info

def check_http2(url):

    http2_supported = False
    
    host, path, scheme, port = parse_url(url)

    if scheme == 'http':
        http2_supported = check_http2_http(host, port)
            
    else:  
        http2_supported = check_http2_https(host, port)

        return http2_supported
    
def check_http2_http(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((host, port))

    request = f"OPTIONS / HTTP/1.1\r\n"
    request += f"Host: {host}\r\n"
    request += f"Connection: keep-alive\r\n"
    request += f"Upgrade: h2c\r\n"  
    request += f"Accept: */*\r\n"
    request += f"\r\n"  

    s.sendall(request.encode())

    response = b""

    while True:
                data = s.recv(4096)
                if not data:
                    break
                response += data

    s.close()

    response_text = response.decode(errors='ignore')
    
    if 'HTTP2-Settings:' in response_text:
        return True
    if 'Upgrade: h2c' in response_text:
        return True
        
    return False

def check_http2_https(host, port):
    context = ssl.create_default_context()
    context.set_alpn_protocols(['h2', 'http/1.1'])
    
    conn = context.wrap_socket(socket.socket(socket.AF_INET), server_hostname=host)
    conn.connect((host, port))

    negotiated_protocol = conn.selected_alpn_protocol()
    
    http2_supported = negotiated_protocol == 'h2'
     
    conn.close()
    return http2_supported

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 WebTester.py <URL>")
        sys.exit(1)

    url = sys.argv[1]

    final_response, final_url, password_protected = handle_redirects(url)

    http2_supported = check_http2(final_url)

    if final_response:
        header, body = parse_response(final_response)
        cookies = find_cookies(header)
        
        print(f"1. Supports HTTP2: {http2_supported}")
        print(f"2. List of cookies: \n{cookies}")
        if password_protected:
            print(f"3. Password protected: Yes")
        else:
            print(f"3. Password protected: No")
    else:
        print("Failed to get final resopnse")
    

if __name__ == "__main__":
    main()