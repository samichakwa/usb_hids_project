#!/usr/bin/env python3
# agent_code.py - USB HIDS Client Agent
# Served from central server and executed on protected machines

import sys
import os
import logging
import subprocess
import threading
import time
from datetime import datetime

import requests
import dbus
import dbus.mainloop.glib
from gi.repository import GLib

import clamd
import pyinotify

# ────────────────────────────────────────────────
# Command-line arguments from systemd service
# ────────────────────────────────────────────────

if len(sys.argv) != 3:
    print("Usage: python3 usb_hids_agent.py <server_url> <agent_name>")
    sys.exit(1)

SERVER_URL = sys.argv[1].rstrip('/')
AGENT_NAME = sys.argv[2].strip()

# ────────────────────────────────────────────────
# Logging setup (journalctl + file)
# ────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler("/var/log/usb_hids_agent.log"),
        logging.StreamHandler(sys.stdout)
    ]
)

logging.info(f"USB HIDS Agent v1.0 starting | Agent: {AGENT_NAME} | Server: {SERVER_URL}")

# ────────────────────────────────────────────────
# ClamAV connection
# ────────────────────────────────────────────────

clamd_socket = None
try:
    clamd_socket = clamd.ClamdUnixSocket()
    logging.info("Connected to ClamAV daemon")
except Exception as e:
    logging.error(f"Cannot connect to clamd: {e} → scanning disabled")

# ────────────────────────────────────────────────
# Ask server: allow or block this device?
# ────────────────────────────────────────────────

def ask_server_for_decision(device_info):
    try:
        r = requests.post(
            f"{SERVER_URL}/api/check_device",
            json=device_info,
            timeout=10
        )
        r.raise_for_status()
        decision = r.json().get("decision", "block")
        logging.info(f"Server decision for {device_info['hash_value'][:12]}...: {decision}")
        return decision
    except Exception as e:
        logging.error(f"Server unreachable → default block ({e})")
        return "block"

# ────────────────────────────────────────────────
# Report malware detection to central server
# ────────────────────────────────────────────────

def report_malware_to_server(device_hash, device_name, details="Infected files found"):
    payload = {
        "agent_name": AGENT_NAME,
        "device_hash": device_hash,
        "device_name": device_name,
        "malware_details": details
    }
    try:
        r = requests.post(
            f"{SERVER_URL}/api/report_malware",
            json=payload,
            timeout=8
        )
        r.raise_for_status()
        logging.info("Malware report successfully sent to server")
    except Exception as e:
        logging.error(f"Failed to report malware: {e}")

# ────────────────────────────────────────────────
# Scan mounted volume with ClamAV
# ────────────────────────────────────────────────

def scan_usb(mount_point):
    if clamd_socket is None:
        logging.error("ClamAV unavailable → treat as suspicious")
        return True

    if not os.path.ismount(mount_point):
        logging.warning(f"Not mounted: {mount_point}")
        return False

    logging.info(f"Starting ClamAV scan → {mount_point}")
    try:
        result = clamd_socket.scan(mount_point)
        malicious = False
        infected_files = []
        for path, (status, signature, _) in result.items():
            if status == "FOUND":
                logging.critical(f"→ MALWARE: {path} → {signature}")
                infected_files.append(f"{path} ({signature})")
                malicious = True
        if malicious:
            report_malware_to_server(
                device_hash="unknown",  # will be set in caller
                device_name="unknown",
                details="; ".join(infected_files) if infected_files else "Multiple infected files"
            )
        return malicious
    except Exception as e:
        logging.error(f"ClamAV scan error: {e}")
        return True  # fail → block

# ────────────────────────────────────────────────
# Monitor file system events on mounted USB
# ────────────────────────────────────────────────

class UsbFileHandler(pyinotify.ProcessEvent):
    def process_IN_CREATE(self, event):
        logging.info(f"CREATE → {event.pathname}")
    def process_IN_DELETE(self, event):
        logging.info(f"DELETE → {event.pathname}")
    def process_IN_MODIFY(self, event):
        logging.info(f"MODIFY → {event.pathname}")
    def process_IN_MOVED_TO(self, event):
        logging.info(f"MOVE IN → {event.pathname}")
    def process_IN_MOVED_FROM(self, event):
        logging.info(f"MOVE OUT → {event.pathname}")

def start_file_monitor(path):
    if not os.path.exists(path) or not os.path.ismount(path):
        logging.warning(f"Invalid monitor path: {path}")
        return

    wm = pyinotify.WatchManager()
    notifier = pyinotify.Notifier(wm, UsbFileHandler())
    mask = (
        pyinotify.IN_CREATE |
        pyinotify.IN_DELETE |
        pyinotify.IN_MODIFY |
        pyinotify.IN_MOVED_TO |
        pyinotify.IN_MOVED_FROM
    )
    wm.add_watch(path, mask, rec=True, auto_add=True)
    logging.info(f"Monitoring active (recursive): {path}")
    notifier.loop()

# ────────────────────────────────────────────────
# Main USB device insertion handler
# ────────────────────────────────────────────────

def on_usb_event(interface, properties):
    if 'ID_VENDOR' not in properties:
        return

    dev_path = properties.get('DEVNAME', 'unknown')           # /dev/bus/usb/...
    block_dev = properties.get('Device', b'').decode(errors='ignore')  # /dev/sdb1 etc.

    vendor_id  = properties.get('ID_VENDOR_ID', '????')
    model_id   = properties.get('ID_MODEL_ID', '????')
    serial     = properties.get('ID_SERIAL_SHORT', '')
    model_name = properties.get('ID_MODEL', 'Unknown USB Device')

    # Get USBGuard hash (best identifier)
    device_hash = "unknown"
    try:
        out = subprocess.check_output(
            ['usbguard', 'list-devices', '-d', dev_path],
            timeout=8, stderr=subprocess.DEVNULL
        ).decode()
        if 'hash "' in out:
            device_hash = out.split('hash "')[1].split('"')[0]
    except Exception as e:
        logging.warning(f"Failed to get USBGuard hash: {e}")

    device_info = {
        "hash_value": device_hash,
        "agent_name": AGENT_NAME,
        "device_name": model_name,
        "vendor_product": f"{vendor_id}:{model_id}",
        "serial": serial,
        "timestamp": datetime.now().isoformat()
    }

    logging.info(f"USB inserted | hash: {device_hash[:16]}… | {model_name}")

    decision = ask_server_for_decision(device_info)

    if decision != "allow":
        logging.info("Device blocked by server policy")
        return

    # ─── Device is allowed ──────────────────────────────────────

    logging.info("Authorizing device with USBGuard")

    try:
        subprocess.run(['usbguard', 'allow-device', dev_path], check=True, timeout=12)

        mount_point = None

        # Attempt automatic mount with udisksctl
        if block_dev and block_dev.startswith('/dev/'):
            try:
                cmd = ['udisksctl', 'mount', '-b', block_dev]
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
                if res.returncode == 0:
                    for line in res.stdout.splitlines():
                        if " at " in line:
                            mount_point = line.split(" at ")[-1].strip()
                            break
                    if mount_point:
                        logging.info(f"Successfully mounted at: {mount_point}")
            except Exception as e:
                logging.warning(f"udisksctl mount failed: {e}")

        # Fallback if udisksctl didn't work
        if not mount_point:
            mount_point = f"/mnt/usb_{int(time.time())}"
            os.makedirs(mount_point, exist_ok=True)
            logging.warning(f"Using fallback mount point: {mount_point}")

        # ─── Scan for malware ───────────────────────────────────

        if scan_usb(mount_point):
            logging.critical("Malware detected → blocking device")
            subprocess.run(['usbguard', 'block-device', dev_path], timeout=10)
            # Try unmount
            if block_dev:
                subprocess.run(['udisksctl', 'unmount', '-b', block_dev], timeout=10, stderr=subprocess.DEVNULL)
            return

        # ─── Device clean → start monitoring ────────────────────

        logging.info("Device clean → starting file monitoring")
        threading.Thread(
            target=start_file_monitor,
            args=(mount_point,),
            daemon=True
        ).start()

    except Exception as e:
        logging.error(f"Error processing allowed device: {e}")

# ────────────────────────────────────────────────
# Start DBus event listener
# ────────────────────────────────────────────────

def main():
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SystemBus()

    bus.add_signal_receiver(
        on_usb_event,
        dbus_interface='org.freedesktop.DBus.Properties',
        signal_name='PropertiesChanged',
        path_keyword='path',
        path_prefix='/org/freedesktop/UDisks2/block_devices'
    )

    logging.info("Agent initialized. Waiting for USB device events...")
    loop = GLib.MainLoop()
    loop.run()

if __name__ == '__main__':
    main()