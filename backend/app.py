#!/usr/bin/env python3
"""RastroSOC Application Factory & Scheduler Compatibility Entrypoint."""
import os

from flask import Flask

from api import register_routers
from api.deps import (
    append_audit,
    ch_insert,
    ch_query,
    dispatch_notifications,
    load_config,
    save_config,
)

__all__ = [
    "app",
    "create_app",
    "append_audit",
    "ch_insert",
    "ch_query",
    "dispatch_notifications",
    "load_config",
    "save_config",
]


def create_app() -> Flask:
    """Instantiate Flask app and register all modular API Blueprints."""
    tpl_dir = (
        "/opt/rastrosoc/templates"
        if os.path.isdir("/opt/rastrosoc/templates")
        else os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")
    )
    flask_app = Flask(__name__, template_folder=tpl_dir)
    register_routers(flask_app)
    return flask_app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8090)
