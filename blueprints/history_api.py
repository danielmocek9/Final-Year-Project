"""History API routes."""
from flask import Blueprint, jsonify
from database import _get_all_tasks

history_api_bp = Blueprint("history_api", __name__, url_prefix="/api")


@history_api_bp.route("/history")
def get_history():
    tasks = _get_all_tasks()
    print(f"[HISTORY] Loaded {len(tasks)} tasks from database")

    history_list = []
    for task in tasks:
        history_list.append({
            "task_id": task["task_id"],
            "malware_name": task["malware_name"] or "—",
            "filename": task["filename"] or "—",
            "status": task["status"] or "unknown",
            "submitted_at": task["submitted_at"],
            "completed_at": task["completed_at"],
        })

    total = len(history_list)
    completed = sum(1 for h in history_list if h["status"] in ["reported", "completed"])
    failed = sum(1 for h in history_list if h["status"] == "failed")

    return jsonify({
        "history": history_list,
        "stats": {
            "total": total,
            "completed": completed,
            "failed": failed,
            "success_rate": (completed / total * 100) if total > 0 else 0,
        }
    })
