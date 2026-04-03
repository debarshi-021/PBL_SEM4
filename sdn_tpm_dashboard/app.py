"""Flask dashboard for TPM/OpenSSL-style SDN USB authentication."""

from __future__ import annotations

from pathlib import Path
from threading import Lock

from flask import Flask, jsonify, render_template, request

from usb_detector import scan_path, start_usb_monitor_thread
from verifier import verify_device_payload

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_SAMPLE_SCAN = BASE_DIR / "sample_usb" / "trusted"

state_lock = Lock()
device_state = {
    "status": "WAITING",
    "path": None,
    "message": "Insert a USB device to start authentication.",
}


def process_detected_path(device_path: str) -> None:
    """Verify detected USB payload and update global state."""
    print(f"[VERIFYING] {device_path}")
    is_valid = verify_device_payload(device_path)

    with state_lock:
        device_state["path"] = device_path
        if is_valid:
            device_state["status"] = "AUTHENTICATED"
            device_state["message"] = "Device signature verified successfully."
            print("[AUTH SUCCESS]")
        else:
            device_state["status"] = "REJECTED"
            device_state["message"] = "Device verification failed or signature missing."
            print("[AUTH FAIL]")


@app.route("/")
def dashboard():
    """Render dashboard page."""
    return render_template("index.html")


@app.route("/status")
def status():
    """Return current device authentication status."""
    with state_lock:
        return jsonify(device_state)


@app.route("/scan", methods=["POST"])
def scan_device():
    """Manual scan trigger for local demo/testing paths."""
    payload = request.get_json(silent=True) or {}
    scan_target = payload.get("path") or str(DEFAULT_SAMPLE_SCAN)
    scan_path(scan_target, process_detected_path)
    with state_lock:
        return jsonify(device_state)


if __name__ == "__main__":
    start_usb_monitor_thread(process_detected_path)
    app.run(host="0.0.0.0", port=5000, debug=True)
