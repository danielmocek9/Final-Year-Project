"""Screenshot API routes."""
from flask import Blueprint, jsonify, Response
from config import SCREENSHOTS_DIR

screenshots_bp = Blueprint("screenshots", __name__)


@screenshots_bp.route("/api/vnc/screenshots/<int:task_id>")
def get_screenshots(task_id):
    task_dir = SCREENSHOTS_DIR / f"task_{task_id}"

    if not task_dir.exists():
        return jsonify({"screenshots": []})

    screenshots = sorted(task_dir.glob("screenshot_*.png"))
    urls = [f"/screenshots/task_{task_id}/{img.name}" for img in screenshots]

    return jsonify({"screenshots": urls})


@screenshots_bp.route("/screenshots/<path:filepath>")
def serve_screenshot(filepath):

    try:
        file_path = SCREENSHOTS_DIR / filepath
        if not str(file_path.resolve()).startswith(str(SCREENSHOTS_DIR.resolve())):
            return jsonify({"error": "Invalid path"}), 403
        if not file_path.exists():
            return jsonify({"error": "Not found"}), 404
        return Response(open(file_path, "rb"), mimetype="image/png")
    except Exception as e:
        return jsonify({"error": str(e)}), 500
