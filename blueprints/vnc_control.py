"""VNC and websockify control routes."""
import subprocess
import signal
import os
import sys
import shutil
import socket
from flask import Blueprint, jsonify

import state

vnc_bp = Blueprint("vnc", __name__, url_prefix="/api/vnc")


@vnc_bp.route("/start", methods=["POST"])
def vnc_start():
    if state._websockify_proc and state._websockify_proc.poll() is None:
        return jsonify({"status": "already_running"})
    websockify_bin = shutil.which("websockify") or None
    cmd = (
        [websockify_bin, "--web", os.path.expanduser("~/noVNC"), "6080", "127.0.0.1:5900"]
        if websockify_bin
        else [sys.executable, "-m", "websockify", "--web", os.path.expanduser("~/noVNC"), "6080", "127.0.0.1:5900"]
    )
    try:
        state._websockify_proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return jsonify({"status": "started", "pid": state._websockify_proc.pid})
    except FileNotFoundError:
        return jsonify({"error": "websockify not found — run: pip install websockify"}), 500


@vnc_bp.route("/stop", methods=["POST"])
def vnc_stop():
    if state._websockify_proc and state._websockify_proc.poll() is None:
        state._websockify_proc.send_signal(signal.SIGTERM)
        state._websockify_proc = None
        return jsonify({"status": "stopped"})
    return jsonify({"status": "not_running"})


@vnc_bp.route("/status")
def vnc_status():
    running = state._websockify_proc is not None and state._websockify_proc.poll() is None
    return jsonify({"running": running})


@vnc_bp.route("/probe")
def vnc_probe():
    try:
        with socket.create_connection(("127.0.0.1", 5900), timeout=1):
            pass
        return jsonify({"ready": True})
    except OSError:
        return jsonify({"ready": False})
