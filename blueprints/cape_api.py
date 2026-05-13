"""CAPE sandbox API proxy routes."""
from flask import Blueprint, request, jsonify, Response, stream_with_context
import requests as http
import psutil
import os

from config import CAPE_API
from database import _add_task_to_db

cape_api_bp = Blueprint("cape_api", __name__, url_prefix="/api")


@cape_api_bp.route("/status")
def cape_status():
    try:
        r = http.get(f"{CAPE_API}/apiv2/cuckoo/status/", timeout=5)
        return jsonify(r.json())
    except http.exceptions.ConnectionError:
        return jsonify({"error": "Cannot reach CAPE — is it running on :8000?"}), 503


@cape_api_bp.route("/submit", methods=["POST"])
def submit():
    uploaded = request.files.get("file")
    if not uploaded:
        return jsonify({"error": "No file provided"}), 400

    print(f"[SUBMIT] Submitting file: {uploaded.filename}")

    data = {
        "timeout": request.form.get("timeout", "120"),
        "enforce_timeout": "1" if request.form.get("enforce_timeout") else "0",
    }
    machine = request.form.get("machine", "").strip()
    if machine:
        data["machine"] = machine

    try:
        r = http.post(
            f"{CAPE_API}/apiv2/tasks/create/file/",
            files={"file": (uploaded.filename, uploaded.stream, uploaded.content_type)},
            data=data,
            timeout=30,
        )
        result = r.json()
        print(f"[SUBMIT] Status code: {r.status_code}, Response keys: {result.keys()}")
        print(f"[SUBMIT] Full response: {result}")

        task_id = None
        if r.status_code == 200:
            if "data" in result and "task_ids" in result["data"]:
                task_ids_list = result["data"]["task_ids"]
                if task_ids_list:
                    task_id = task_ids_list[0]
                    _add_task_to_db(task_id, uploaded.filename, status="pending")
                    print(f"[SUBMIT] Task {task_id} added to database")
            else:
                print(f"[SUBMIT] No task_ids found in response!")
        else:
            print(f"[SUBMIT] Non-200 status code: {r.status_code}")

        return jsonify(result), r.status_code
    except http.exceptions.ConnectionError:
        return jsonify({"error": "Cannot reach CAPE"}), 503


@cape_api_bp.route("/task/<int:task_id>")
def task_status(task_id):
    try:
        r = http.get(f"{CAPE_API}/apiv2/tasks/view/{task_id}/", timeout=5)
        return jsonify(r.json()), r.status_code
    except http.exceptions.ConnectionError:
        return jsonify({"error": "Cannot reach CAPE"}), 503


@cape_api_bp.route("/task/<int:task_id>/stats")
def task_stats(task_id):
    """Get CPU and RAM stats for a running task by monitoring the KVM process."""
    try:
        task_r = http.get(f"{CAPE_API}/apiv2/tasks/view/{task_id}/", timeout=5)
        task_data = task_r.json().get("data", {})
        machine_name = task_data.get("machine")
        status = task_data.get("status", "").lower()
        if status not in ["running", "processing"]:
            return jsonify({
                "cpu": None,
                "ram": None,
                "status": status,
                "message": "Task not running"
            })

        if not machine_name:
            return jsonify({"error": "Machine not found"}), 404

        kvm_process = None
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            try:
                if 'qemu' in proc.info['name']:
                    cmdline = proc.info['cmdline'] or []
                    if any(machine_name in arg for arg in cmdline):
                        kvm_process = proc
                        break
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass

        if not kvm_process:
            return jsonify({
                "cpu": None,
                "ram": None,
                "status": status,
                "message": "KVM process not found for machine"
            }), 404

        try:
            cpu_percent = kvm_process.cpu_percent(interval=0.1)
            memory_info = kvm_process.memory_info()
            memory_mb = memory_info.rss / (1024 * 1024)
            total_memory = psutil.virtual_memory().total / (1024 * 1024)
            ram_percent = (memory_mb / total_memory) * 100

            return jsonify({
                "cpu": round(cpu_percent, 1),
                "ram": round(ram_percent, 1),
                "status": status,
                "machine": machine_name,
                "memory_mb": round(memory_mb, 1)
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return jsonify({
                "cpu": None,
                "ram": None,
                "status": status,
                "message": "Cannot access process stats"
            }), 403

    except http.exceptions.ConnectionError:
        return jsonify({"error": "Cannot reach CAPE"}), 503
    except Exception as e:
        return jsonify({"error": str(e), "cpu": None, "ram": None}), 500


@cape_api_bp.route("/report/<int:task_id>")
def get_report(task_id):
    lines_limit = request.args.get("lines", type=int)
    try:
        r = http.get(
            f"{CAPE_API}/apiv2/tasks/get/report/{task_id}/",
            timeout=60,
            stream=True,
        )

        if r.status_code == 200:
            try:
                report_data = r.json()
                malware_name = "—"

                detections = report_data.get("detections", {})
                if detections:
                    if isinstance(detections, dict):
                        malware_name = ", ".join(str(v) for v in detections.values() if v)
                    elif isinstance(detections, list):
                        detection_names = []
                        for item in detections:
                            if isinstance(item, dict):
                                name = item.get("name") or next((str(v) for v in item.values() if v), None)
                                if name:
                                    detection_names.append(name)
                            elif isinstance(item, str):
                                detection_names.append(item)
                        malware_name = ", ".join(detection_names) if detection_names else "—"
                elif report_data.get("info", {}).get("package"):
                    malware_name = report_data["info"]["package"]
                task_resp = http.get(f"{CAPE_API}/apiv2/tasks/view/{task_id}/", timeout=5)
                task_data = task_resp.json().get("data", {})
                status = (task_data.get("status") or "unknown").lower()
                _add_task_to_db(task_id, task_data.get("target", {}).get("file", {}).get("name", "—"),
                               malware_name, status)
                print(f"[REPORT] Task {task_id} updated: {malware_name}")
            except Exception as e:
                print(f"[REPORT] Error extracting malware name: {e}")
            r = http.get(
                f"{CAPE_API}/apiv2/tasks/get/report/{task_id}/",
                timeout=60,
                stream=True,
            )

        if lines_limit:
            lines = []
            for chunk in r.iter_lines():
                lines.append(chunk.decode("utf-8", errors="replace"))
                if len(lines) >= lines_limit:
                    break
            return Response("\n".join(lines), content_type="text/plain", status=r.status_code)
        return Response(
            stream_with_context(r.iter_content(chunk_size=8192)),
            content_type=r.headers.get("content-type", "application/json"),
            status=r.status_code,
        )
    except http.exceptions.ConnectionError:
        return jsonify({"error": "Cannot reach CAPE"}), 503
