import os
import subprocess

from flask import render_template

import app as backend_app


def test_index_and_login_templates_render_cleanly():
    with backend_app.app.test_request_context("/rastro/"):
        html = render_template("index.html", user="admin")
        assert "Operator: <b class=\"txt-hi\">admin</b>" in html
        assert "/rastro-assets/rastro-core.js?v=1" in html
        assert "/rastro-assets/rastro-workflows.js?v=3" in html
        # All 25 main section views preserved
        for vid in (
            "v-overview", "v-triage", "v-cases", "v-approvals", "v-hunt",
            "v-context-graph", "v-advisor", "v-reports", "v-slides", "v-replay",
            "v-tech-stack", "v-search", "v-correlations", "v-ndr", "v-mitre",
            "v-iocs", "v-edr", "v-exposure", "v-cwpp", "v-pqc",
            "v-seams", "v-automation", "v-governance", "v-settings", "v-docs",
        ):
            assert f'id="{vid}"' in html, f"Missing section {vid}"
        # All sidebar count badge IDs preserved
        for bid in ("nav-tri-cnt", "nav-case-cnt", "nav-apr-cnt", "nav-ms", "nav-corr-cnt", "nav-mitre", "nav-edr-cnt", "nav-exp-cnt"):
            assert f'id="{bid}"' in html, f"Missing nav badge {bid}"
        assert "render falcon graph" not in html.lower()
        assert "crowdstrike falcon" not in html.lower()

        login_html = render_template("login.html")
        assert "RastroSOC" in login_html


def test_frontend_js_syntax():
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    for js_rel in ("assets/rastro-core.js", "assets/rastro-workflows.js"):
        p = os.path.join(root, js_rel)
        res = subprocess.run(["node", "--check", p], capture_output=True, text=True, check=False)
        assert res.returncode == 0, f"Syntax check failed for {js_rel}: {res.stderr}"
