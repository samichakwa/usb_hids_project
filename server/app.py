# ~/usb_hids_project/server/app.py

from flask import Flask, request, jsonify, render_template, redirect, url_for, Response
import csv
import os
from datetime import datetime
import socket

app = Flask(__name__)
app.config['SECRET_KEY'] = 'change-this-in-production-please-123'

# Paths to CSV storage files
RULES_FILE = 'rules.csv'
ALERTS_FILE = 'alerts.csv'

# ────────────────────────────────────────────────
# Helper functions for CSV read/write
# ────────────────────────────────────────────────

def read_csv(file_path, fieldnames):
    if not os.path.exists(file_path):
        return []
    with open(file_path, 'r', newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f, fieldnames=fieldnames)
        return list(reader)[1:] if os.stat(file_path).st_size > 0 else []  # skip header if exists

def append_to_csv(file_path, row, fieldnames):
    file_exists = os.path.exists(file_path) and os.stat(file_path).st_size > 0
    with open(file_path, 'a', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if not file_exists:
            writer.writeheader()
        writer.writerow(row)

def update_alert_handled(alert_id):
    if not os.path.exists(ALERTS_FILE):
        return
    rows = []
    fieldnames = ['id', 'agent_name', 'agent_ip', 'device_hash', 'device_name', 'alert_type', 'message', 'created_at', 'is_handled']
    with open(ALERTS_FILE, 'r', newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        rows = list(reader)
    
    for row in rows:
        if row.get('id') == str(alert_id):
            row['is_handled'] = 'True'
            break
    
    with open(ALERTS_FILE, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

# ────────────────────────────────────────────────
# API endpoint – called by every agent on every USB insert
# ────────────────────────────────────────────────

@app.route('/api/check_device', methods=['POST'])
def api_check_device():
    data = request.get_json(force=True, silent=True) or {}

    required = {'hash_value', 'agent_name'}
    if not all(k in data for k in required):
        return jsonify({"error": "missing required fields"}), 400

    # Read all allow rules
    rules = read_csv(RULES_FILE, ['rule_type', 'hash_value', 'vendor_product', 'serial', 'device_name', 'added_at'])
    allowed_hashes = {r['hash_value'] for r in rules if r['rule_type'] == 'allow'}

    if data['hash_value'] in allowed_hashes:
        return jsonify({"decision": "allow"})

    # Not allowed → log alert
    alert = {
        'id': str(len(read_csv(ALERTS_FILE, ['id'])) + 1),
        'agent_name': data['agent_name'],
        'agent_ip': data.get('agent_ip', request.remote_addr),
        'device_hash': data['hash_value'],
        'device_name': data.get('device_name', 'Unknown device'),
        'alert_type': 'new_device',
        'message': f"Unknown USB device detected: {data.get('device_name', 'no name')}",
        'created_at': datetime.now().isoformat(),
        'is_handled': 'False'
    }
    append_to_csv(ALERTS_FILE, alert, ['id','agent_name','agent_ip','device_hash','device_name','alert_type','message','created_at','is_handled'])

    return jsonify({"decision": "block"})

# ────────────────────────────────────────────────
# Admin dashboard
# ────────────────────────────────────────────────

@app.route('/admin')
def admin_dashboard():
    rules = read_csv(RULES_FILE, ['rule_type', 'hash_value', 'vendor_product', 'serial', 'device_name', 'added_at'])
    alerts = read_csv(ALERTS_FILE, ['id','agent_name','agent_ip','device_hash','device_name','alert_type','message','created_at','is_handled'])
    pending_alerts = [a for a in alerts if a['is_handled'] == 'False']
    return render_template('admin_dashboard.html', rules=rules, alerts=pending_alerts)

# ────────────────────────────────────────────────
# Add new rule manually (from form)
# ────────────────────────────────────────────────

@app.route('/admin/add_rule', methods=['POST'])
def add_rule():
    rule = {
        'rule_type': request.form.get('rule_type'),
        'hash_value': request.form.get('hash_value'),
        'vendor_product': request.form.get('vendor_product', ''),
        'serial': request.form.get('serial', ''),
        'device_name': request.form.get('device_name', ''),
        'added_at': datetime.now().isoformat()
    }
    append_to_csv(RULES_FILE, rule, ['rule_type', 'hash_value', 'vendor_product', 'serial', 'device_name', 'added_at'])
    return redirect(url_for('admin_dashboard'))

# ────────────────────────────────────────────────
# Mark alert as handled
# ────────────────────────────────────────────────

@app.route('/admin/mark_read/<alert_id>')
def mark_read(alert_id):
    update_alert_handled(alert_id)
    return redirect(url_for('admin_dashboard'))

# ────────────────────────────────────────────────
# Deploy page
# ────────────────────────────────────────────────

@app.route('/admin/deploy')
def admin_deploy():
    try:
        server_ip = socket.gethostbyname(socket.gethostname())
    except:
        server_ip = "127.0.0.1"
    return render_template('deploy_agent.html', default_server_ip=server_ip)

# ────────────────────────────────────────────────
# Serve install script
# ────────────────────────────────────────────────

@app.route('/deploy/install.sh')
def serve_install_script():
    server_ip = request.args.get('server_ip', '127.0.0.1')
    agent_name = request.args.get('agent_name', 'unnamed-agent').replace(' ', '_')

    script = f"""#!/usr/bin/env bash
set -euo pipefail

echo "Installing USB HIDS client agent..."

apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \\
    python3 python3-pip usbguard clamav clamav-daemon \\
    python3-dbus inotify-tools curl

pip3 install --no-cache-dir requests pyinotify clamd dbus-python

curl -sSL -o /usr/local/bin/usb_hids_agent.py \\
    http://{server_ip}:5000/deploy/agent.py

chmod +x /usr/local/bin/usb_hids_agent.py

cat > /etc/systemd/system/usb-hids-agent.service << 'EOT'
[Unit]
Description=USB HIDS Client Agent
After=network-online.target usbguard.service clamav-freshclam.service
Wants=network-online.target

[Service]
ExecStart=/usr/bin/python3 /usr/local/bin/usb_hids_agent.py {server_ip} {agent_name}
Restart=always
RestartSec=7
User=root
Environment=PYTHONUNBUFFERED=1
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOT

systemctl daemon-reload
systemctl enable --now usb-hids-agent.service

echo "Agent installed and running."
echo "Check: systemctl status usb-hids-agent"
echo "Logs: journalctl -u usb-hids-agent -f"
"""

    return Response(script, mimetype='text/plain')

# ────────────────────────────────────────────────
# Placeholder for agent code (next file)
# ────────────────────────────────────────────────
 @app.route('/deploy/agent.py')
def serve_agent_code():
    try:
        with open('agent_code.py', 'r', encoding='utf-8') as f:
            return Response(f.read(), mimetype='text/plain')
    except FileNotFoundError:
        return "# Error: agent_code.py not found on server", 500
# ────────────────────────────────────────────────
# New: Endpoint for agents to report malware
# ────────────────────────────────────────────────

@app.route('/api/report_malware', methods=['POST'])
def api_report_malware():
    data = request.get_json(force=True, silent=True) or {}

    required = {'agent_name', 'device_hash', 'device_name', 'malware_details'}
    if not all(k in data for k in required):
        return jsonify({"error": "missing required fields"}), 400

    alert = {
        'id': str(len(read_csv(ALERTS_FILE, ['id'])) + 1),
        'agent_name': data['agent_name'],
        'agent_ip': data.get('agent_ip', request.remote_addr),
        'device_hash': data['device_hash'],
        'device_name': data['device_name'],
        'alert_type': 'malware_found',
        'message': f"Malware detected: {data['malware_details']}",
        'created_at': datetime.now().isoformat(),
        'is_handled': 'False'
    }
    append_to_csv(ALERTS_FILE, alert, ['id','agent_name','agent_ip','device_hash','device_name','alert_type','message','created_at','is_handled'])

    return jsonify({"status": "reported"})
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
