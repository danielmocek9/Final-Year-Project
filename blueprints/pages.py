"""Page rendering routes."""
from flask import Blueprint, render_template
from background import start_screenshot_capture

pages_bp = Blueprint("pages", __name__)


@pages_bp.route("/")
def index():
    return render_template("index.html")


@pages_bp.route("/history")
def history():
    return render_template("history.html")


@pages_bp.route("/task/<int:task_id>")
def task(task_id):
    # Start screenshot 
    start_screenshot_capture(task_id)
    return render_template("task.html", task_id=task_id)


@pages_bp.route("/report/<int:task_id>")
def report(task_id):
    return render_template("report.html", task_id=task_id)
