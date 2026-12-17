import json
import os

import app as backend_app


def _load_golden():
    p = os.path.join(os.path.dirname(__file__), "golden_routes.json")
    with open(p, "r", encoding="utf-8") as f:
        return json.load(f)


def test_route_parity_with_golden_snapshot():
    golden = _load_golden()
    actual_map = {}
    for rule in backend_app.app.url_map.iter_rules():
        if rule.endpoint == "static":
            continue
        methods = sorted(m for m in rule.methods if m not in ("HEAD", "OPTIONS"))
        actual_map.setdefault(rule.rule, set()).update(methods)

    missing = []
    method_mismatches = []
    for path, methods in golden:
        if path not in actual_map:
            missing.append((path, methods))
        else:
            exp_set = set(methods)
            if not exp_set.issubset(actual_map[path]):
                method_mismatches.append((path, sorted(exp_set), sorted(actual_map[path])))

    assert not missing, f"Missing routes after decomposition: {missing}"
    assert not method_mismatches, f"Method mismatches after decomposition: {method_mismatches}"

    # Verify new four-eyes RTR approval routes are also registered
    assert "/rastro-api/rtr/approvals" in actual_map
    assert "GET" in actual_map["/rastro-api/rtr/approvals"]
    assert "/rastro-api/rtr/approvals/<approval_id>/decide" in actual_map
    assert "POST" in actual_map["/rastro-api/rtr/approvals/<approval_id>/decide"]
