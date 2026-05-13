"""CAPE Web UI - Flask application factory."""
from flask import Flask
from blueprints.pages import pages_bp
from blueprints.cape_api import cape_api_bp
from blueprints.history_api import history_api_bp
from blueprints.screenshots import screenshots_bp
from blueprints.vnc_control import vnc_bp
from blueprints.gemini import gemini_bp
from background import start_background_threads


def create_app():
    app = Flask(__name__)

    # Register blueprints
    app.register_blueprint(pages_bp)
    app.register_blueprint(cape_api_bp)
    app.register_blueprint(history_api_bp)
    app.register_blueprint(screenshots_bp)
    app.register_blueprint(vnc_bp)
    app.register_blueprint(gemini_bp)

    return app


app = create_app()
start_background_threads()


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
