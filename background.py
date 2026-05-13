"""Background tasks: status updates and screenshot capture."""
import subprocess
import threading
import time
import asyncio
import requests
from pathlib import Path
from playwright.async_api import async_playwright

from config import CAPE_API, SCREENSHOTS_DIR
from database import _get_all_tasks, _add_task_to_db
import state


def _update_pending_tasks_from_cape():
    tasks = _get_all_tasks()
    for task in tasks:
        if task["status"] not in ["pending", "running"]:
            continue

        try:
            resp = requests.get(f"{CAPE_API}/apiv2/tasks/view/{task['task_id']}/", timeout=5)
            task_data = resp.json().get("data", {})
            status = (task_data.get("status") or "unknown").lower()
            if status != task["status"]:
                _add_task_to_db(task["task_id"], task["filename"], task["malware_name"], status)
                print(f"[UPDATE] Task {task['task_id']} status changed: {task['status']} → {status}")
        except Exception as e:
            print(f"[UPDATE] Error updating task {task['task_id']}: {e}")


def _background_status_updater():
    while True:
        try:
            _update_pending_tasks_from_cape()
        except Exception as e:
            print(f"[UPDATE] Background updater error: {e}")
        time.sleep(10) 


def _screenshot_worker(task_id):
    async def capture_task(task_id):
        task_screenshots_dir = SCREENSHOTS_DIR / f"task_{task_id}"
        task_screenshots_dir.mkdir(exist_ok=True)

        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            page = await browser.new_page(viewport={"width": 1280, "height": 720})

            try:
                print(f"[SCREENSHOTS] Starting capture for task {task_id}")
                await page.goto(f"http://localhost:5000/task/{task_id}", wait_until="load", timeout=10000)
                print(f"[SCREENSHOTS] Page loaded for task {task_id}")

                vnc_ready = False
                try:
                    print(f"[SCREENSHOTS] Waiting for VNC badge on task {task_id}")
                    await page.wait_for_selector("#vnc-badge.badge-ok", timeout=30000)
                    vnc_ready = True
                    print(f"[SCREENSHOTS] VNC badge ready for task {task_id}")
                except Exception as badge_err:
                    print(f"[SCREENSHOTS] VNC badge not ready (will use fallback): {badge_err}")

                    try:
                        print(f"[SCREENSHOTS] Waiting for VNC iframe on task {task_id}")
                        await page.wait_for_selector("#vnc-frame-wrap", timeout=20000)
                        print(f"[SCREENSHOTS] VNC frame found, waiting for stabilization")
                        await page.wait_for_timeout(8000)
                        vnc_ready = True
                        print(f"[SCREENSHOTS] Ready to capture (fallback strategy)")
                    except Exception as frame_err:
                        print(f"[SCREENSHOTS] Frame wait failed: {frame_err}")

                        await page.wait_for_timeout(15000)
                        vnc_ready = True
                        print(f"[SCREENSHOTS] Attempting capture after timeout")

                screenshot_count = 0
                last_status = None
                consecutive_errors = 0

                while True:

                    status = "unknown"
                    try:
                        status_resp = requests.get(f"{CAPE_API}/apiv2/tasks/view/{task_id}/", timeout=5)
                        task_data = status_resp.json().get("data", {})
                        status = (task_data.get("status") or "unknown").lower()

                        if status != last_status:
                            print(f"[SCREENSHOTS] Task {task_id} status: {status}")
                            last_status = status


                        if status not in ["running", "pending"]:
                            print(f"[SCREENSHOTS] Task {task_id} finished with status: {status}")
                            break
                    except Exception as e:
                        print(f"[SCREENSHOTS] Error checking task status for {task_id}: {e}")
                      
                        if consecutive_errors > 10:
                            print(f"[SCREENSHOTS] Too many status check errors for task {task_id}, stopping")
                            break
                        consecutive_errors += 1

                    try:
                       
                        vnc_frame = page.locator("#vnc-frame-wrap")
                        screenshot_path = task_screenshots_dir / f"screenshot_{screenshot_count:02d}.png"
                        await vnc_frame.screenshot(path=str(screenshot_path))
                        print(f"[SCREENSHOTS] Captured screenshot {screenshot_count} for task {task_id}")
                        screenshot_count += 1
                        consecutive_errors = 0  
                    except Exception as e:
                        print(f"[SCREENSHOTS] Failed to capture screenshot {screenshot_count} for task {task_id}: {e}")
                        consecutive_errors += 1
                        if consecutive_errors > 5:
                            print(f"[SCREENSHOTS] Too many capture errors for task {task_id}, stopping")
                            break

                    await page.wait_for_timeout(5000)

                print(f"[SCREENSHOTS] Task {task_id} completed with {screenshot_count} screenshots")

            except Exception as e:
                print(f"[SCREENSHOTS] Error during capture setup for task {task_id}: {e}")
            finally:
                await browser.close()

    try:
        print(f"[SCREENSHOTS] Screenshot worker started for task {task_id}")
        asyncio.run(capture_task(task_id))
        print(f"[SCREENSHOTS] Screenshot worker finished for task {task_id}")
    except Exception as e:
        print(f"[SCREENSHOTS] Screenshot capture failed for task {task_id}: {e}")


def start_screenshot_capture(task_id):
    if task_id in state._screenshot_threads:
        return  

    thread = threading.Thread(target=_screenshot_worker, args=(task_id,), daemon=True)
    thread.start()
    state._screenshot_threads[task_id] = thread


def start_background_threads():
    status_updater_thread = threading.Thread(target=_background_status_updater, daemon=True)
    status_updater_thread.start()
