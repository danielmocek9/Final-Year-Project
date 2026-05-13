"""Configuration and constants."""
import os
from pathlib import Path

CAPE_API = "http://localhost:8000"
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "AIzaSyDMse2IXOR7TN7oDE1jSU66AQQc0JGx5-8")

SCREENSHOTS_DIR = Path(__file__).parent / "screenshots"
ANALYSES_DIR = Path(__file__).parent / "analyses"
DB_PATH = Path(__file__).parent / "cape_history.db"

SCREENSHOTS_DIR.mkdir(exist_ok=True)
ANALYSES_DIR.mkdir(exist_ok=True)
