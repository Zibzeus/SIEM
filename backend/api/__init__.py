#!/usr/bin/env python3
"""RastroSOC API Package: registers domain Blueprints & Pydantic validation handlers."""
from flask import jsonify
from pydantic import ValidationError

from api.routers import (
    agents_mcp,
    auth,
    cases,
    compliance,
    edr_rtr,
    exposure,
    jobs,
    pqc,
    siem,
)


def register_routers(app):
    """Attach all domain Blueprints and global error handlers to the Flask app."""
    for mod in (auth, siem, edr_rtr, exposure, pqc, compliance, agents_mcp, cases, jobs):
        app.register_blueprint(mod.bp)

    @app.errorhandler(ValidationError)
    def _handle_pydantic_validation_error(err: ValidationError):
        return jsonify({"ok": False, "error": "Invalid request payload", "details": err.errors()}), 422
