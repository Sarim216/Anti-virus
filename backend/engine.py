import os
import sys
import yara
import subprocess
import shlex
import ipaddress
import json
import time
import shutil
import threading
import requests
import winreg
from flask import Flask, request, Response
from scanner import Scanner
from suspiciousWPDetector import SuspiciousWPDetector
from systemWatcher import systemWatcher

app = Flask(__name__)

# Global Variables
SYSTEM_DRIVE = os.path.expandvars("%systemdrive%")

# Load SHA256 signatures
SIGNATURES_PATH = os.path.join(".", "rules", "sha256_db.txt")
signatures_data = {}
with open(SIGNATURES_PATH, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            key, value = line.split(":", 1)
            signatures_data[key] = value
        except ValueError:
            continue

print("Signatures loaded!")


def compile_yara_sigs():
    """Compile YARA signatures safely."""
    if getattr(sys, "frozen", False):
        base_path = "./"
    else:
        base_path = app.root_path

    yara_rule_dir = os.path.join(base_path, "signature-base", "yara")
    compiled_rules_path = os.path.join(base_path, "compiledRules")

    if not os.path.isdir(yara_rule_dir):
        return "Cannot find signature base"

    if os.path.isdir(compiled_rules_path):
        # Already compiled
        return "YARA rules already compiled"

    yara_rules = ""
    rule_count = 0

    for root, _, files in os.walk(yara_rule_dir, followlinks=False):
        for file in files:
            if file.startswith((".", "~", "_")):
                continue
            ext = os.path.splitext(file)[1].lower()
            if ext not in {".yar", ".yara"}:
                continue

            yara_rule_file = os.path.join(root, file)
            try:
                with open(yara_rule_file, "r", encoding="utf-8") as yfile:
                    yara_rules += yfile.read()
                rule_count += 1
            except Exception:
                print(f"Error reading signature file {yara_rule_file}")

    try:
        compiled_rules = yara.compile(
            source=yara_rules,
            externals={
                "filename": "",
                "filepath": "",
                "extension": "",
                "filetype": "",
                "md5": "",
                "owner": "",
            },
        )
        compiled_rules.save(compiled_rules_path)
        print(f"Initialized {rule_count} YARA rules")
        return f"Initialized {rule_count} YARA rules"
    except Exception as e:
        return f"Error during YARA rule compilation: {e}"


with app.app_context():
    compile_yara_sigs()

ByteAvengerScanner = Scanner(signatures=signatures_data, rootPath=app.root_path)

thread_resume = threading.Event()


def start_system_watcher(event):
    event.set()
    systemWatcher(ByteAvengerScanner, SYSTEM_DRIVE, event)


real_time_thread = threading.Thread(target=start_system_watcher, args=(thread_resume,))
real_time_thread.start()


@app.route("/setUserSetting", methods=["POST"])
def set_user_setting():
    data = request.get_json(silent=True) or {}
    setting = data.get("setting")
    value = data.get("value")
    if setting == "Real Time Protection":
        if value:
            thread_resume.set()
        else:
            thread_resume.clear()
            print("RTP disabled")
    return "Config Applied!"


@app.route("/getActiveProcesses", methods=["GET"])
def active_process():
    cmd = [
        "powershell",
        "-Command",
        "gps | where {$_.MainWindowTitle } | select ProcessName,Description,Id,Path",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    lines = result.stdout.splitlines()
    return [line for line in lines if line and not line[0].isspace()]


@app.route("/getStartUpItems", methods=["GET"])
def startup_items():
    cmd = [
        "reg",
        "query",
        r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    data = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    if data and data[0].startswith("HKEY_CURRENT_USER"):
        data.pop(0)

    process_info = []
    detector = SuspiciousWPDetector()
    for line in data:
        parts = line.split()
        p_name_parts = []
        enable = None
        for part in parts:
            if part.upper() == "REG_BINARY":
                continue
            if len(part) == 24 and part[0] == "0":
                enable = part[1] == "2"
                continue
            p_name_parts.append(part)
        p_name = " ".join(p_name_parts).strip()
        verdict = detector.classify(p_name) if p_name else None
        process_info.append([p_name, enable, verdict])
    return process_info


@app.route("/toggleItemsForStartup", methods=["POST"])
def toggle_startup_items():
    data = request.get_json(silent=True) or {}
    path = data.get("val", "").rstrip()
    toggle_to = data.get("toggleTo", False)

    enable_value = (
        b"\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        if toggle_to
        else b"\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    )

    with winreg.OpenKeyEx(
        winreg.HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        0,
        winreg.KEY_SET_VALUE,
    ) as key:
        winreg.SetValueEx(key, path, 0, winreg.REG_BINARY, enable_value)

    return "done"


@app.route("/initiateScans", methods=["GET", "POST"])
def scans():
    data = request.get_json(silent=True) or {}
    scan_type = data.get("scanType")
    scan_locations = []

    if scan_type == "Quick":
        appdata_path = os.path.expandvars(r"C:\Users\$USERNAME\AppData")
        temp_path = os.path.expandvars(r"${TEMP}")
        scan_locations = [appdata_path, temp_path]
    elif scan_type == "Full":
        # Full scan placeholder
        scan_locations = [os.path.abspath(os.sep)]
    elif scan_type == "Custom":
        scan_locations = data.get("customScanFiles", [])
    else:
        return "Invalid Scan Type", 400

    report = ByteAvengerScanner.scanFolders(location=scan_locations)
    return report


@app.route("/quarFile", methods=["POST"])
def quar_file():
    data = request.get_json(silent=True) or {}
    original_path = data.get("originalPath")
    detection_space = data.get("detectionSpace")
    ByteAvengerScanner.quar.quarantine(original_path, detection_space)
    return "Done!"


@app.route("/restoreFile", methods=["POST"])
def restore_file():
    data = request.get_json(silent=True) or {}
    original_path = data.get("originalPath")
    thread_resume.clear()
    ByteAvengerScanner.quar.restore(original_path)
    thread_resume.set()
    return "Done!"


@app.route("/removeFile", methods=["POST"])
def remove_file():
    data = request.get_json(silent=True) or {}
    original_path = data.get("originalPath")
    ByteAvengerScanner.quar.remove(original_path)
    return "Done!"


def add_firewall_rules(url):
    try:
        response = requests.get(url, timeout=10)
        response.raise_for_status()
        ips = response.text.splitlines()
        delete_rule = [
            "Powershell",
            "-Command",
            "netsh advfirewall firewall delete rule name='ByteAvenger_AV_IP_RULE'",
        ]
        subprocess.run(delete_rule, capture_output=True, text=True, check=False)

        for ip in ips:
            ip = ip.strip()
            if not ip or ip.startswith("!") or "#" in ip:
                continue
            try:
                ipaddress.ip_address(ip)
                add_rule_cmd = [
                    "Powershell",
                    "-Command",
                    f"netsh advfirewall firewall add rule name='ByteAvenger_AV_IP_RULE' Dir=Out Action=Block RemoteIP={ip}",
                ]
                proc = subprocess.run(
                    add_rule_cmd, capture_output=True, text=True, check=False
                )
                output = proc.stdout.strip()
                if output:
                    yield f"data: {ip} {output} \n\n"
            except Exception as e:
                yield f"data: {e} \n\n"
    except requests.RequestException:
        yield "data: Network Down! \n\n"


def sse_stream(generator_func, *args, **kwargs):
    return Response(generator_func(*args, **kwargs), mimetype="text/event-stream")


def clean_junk():
    local_temp = os.path.expandvars(r"${TEMP}")
    windows_temp = os.path.join(SYSTEM_DRIVE, r"Windows", "Temp")
    prefetch = os.path.join(SYSTEM_DRIVE, r"Windows", "Prefetch")
    now = time.time()
    targets = [prefetch, local_temp, windows_temp]
    removed = []

    for target in targets:
        try:
            for entry in os.listdir(target):
                full_path = os.path.join(target, entry)
                try:
                    mtime = os.stat(full_path).st_mtime
                    if (now - mtime) / 3600 >= 24:
                        size = os.stat(full_path).st_size
                        removed.append((full_path, size))
                        yield f"data: Successfully Removed Files from: {full_path} Size: {size} \n\n"
                except PermissionError:
                    continue
        except PermissionError:
            continue

    for path, _ in removed:
        try:
            if os.path.isdir(path):
                shutil.rmtree(path, ignore_errors=True)
            else:
                os.remove(path)
        except Exception:
            continue


@app.route("/cleanJunk", methods=["POST"])
def stream_clean_junk():
    return sse_stream(clean_junk)


@app.route("/addFirewallRules", methods=["GET", "POST"])
def stream_firewall_rules():
    data = request.get_json(silent=True) or {}
    link = data.get("link")
    if not link:
        return "Missing link", 400
    return sse_stream(add_firewall_rules, link)


@app.route("/executeCommand", methods=["POST"])
def execute_command():
    data = request.get_json(silent=True) or {}
    cmd_data = data.get("commandData", {})
    program = cmd_data.get("program")
    command = cmd_data.get("command")

    if not program or not command:
        return "Invalid command data", 400

    if not shutil.which(program):
        return f"Program not found: {program}", 404

    # Execute without invoking a shell
    subprocess.run([program, "-Command", command], check=False)
    return "Done"


@app.route("/launchProgram", methods=["POST"])
def launch_program():
    data = request.get_json(silent=True) or {}
    program_path = data.get("programPath")
    if not program_path or not os.path.isfile(program_path):
        return f"Cannot open: {program_path}", 404
    try:
        subprocess.Popen([program_path])
        return "Done!"
    except Exception as e:
        return str(e), 500


if __name__ == "__main__":
    # Use a safe default host; allow override via environment variable with validation
    host = os.getenv("FLASK_RUN_HOST", "127.0.0.1")
    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_loopback:
            raise ValueError
    except Exception:
        host = "127.0.0.1"
    app.run(host=host, port=5000, debug=False)