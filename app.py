from flask import Flask, render_template, request, redirect, url_for, flash
import nmap
import re

app = Flask(__name__)
app.secret_key = 'replace_this_with_a_secure_random_key'

def is_valid_ip(ip):
    pattern = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")
    return pattern.match(ip) and all(0 <= int(part) <= 255 for part in ip.split('.'))

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    target_ip = request.form['ip']
    scan_type = request.form.get('scan_type', 'fast')

    if not is_valid_ip(target_ip):
        flash("Invalid IP address. Please enter a valid IPv4 address.", "error")
        return redirect(url_for('index'))

    try:
        scanner = nmap.PortScanner()

        scan_args = {
            'fast': '-T4 -F',              # Fast scan
            'full': '-T4 -p 1-65535',      # Full port scan
            'os': '-O',                    # OS detection (may require sudo)
        }

        arguments = scan_args.get(scan_type, '-T4 -F')

        scanner.scan(hosts=target_ip, arguments=arguments)

        result = []
        for host in scanner.all_hosts():
            for proto in scanner[host].all_protocols():
                ports = scanner[host][proto].keys()
                for port in sorted(ports):
                    result.append({
                        'port': port,
                        'state': scanner[host][proto][port]['state'],
                        'service': scanner[host][proto][port].get('name', 'unknown')
                    })

        return render_template('index.html', scan_result=result, ip=target_ip)

    except Exception as e:
        flash(f"Error during scan: {str(e)}", "error")
        return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True)
