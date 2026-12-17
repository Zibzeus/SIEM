import os
import xml.etree.ElementTree as ET

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RULES_DIR = os.path.join(ROOT, "detection-rules")


def _parse_ossec_xml(path: str) -> ET.Element:
    with open(path, "r", encoding="utf-8") as f:
        raw = f.read()
    # Wazuh/OSSEC XML rule and decoder files often contain multiple root <group> or <decoder> blocks
    return ET.fromstring(f"<rastro_xml_bundle>\n{raw}\n</rastro_xml_bundle>")


def test_single_ioa_source_of_truth_and_valid_xml():
    stale_dup = os.path.join(RULES_DIR, "rules", "zz-rastro_ioa_rules.xml")
    assert not os.path.exists(stale_dup), "Stale duplicate IOA rules file must stay deleted"

    canonical_ioa = os.path.join(RULES_DIR, "zz-rastro_ioa_rules.xml")
    assert os.path.exists(canonical_ioa)
    ioa_root = _parse_ossec_xml(canonical_ioa)
    ioa_ids = {el.attrib["id"] for el in ioa_root.findall(".//rule") if "id" in el.attrib}
    assert "102001" in ioa_ids and "102014" in ioa_ids and "102015" in ioa_ids

    seen_rule_ids: dict[str, str] = {}
    for root, _, files in os.walk(RULES_DIR):
        for fname in sorted(files):
            if not (fname.endswith(".xml") or fname == "agent.conf"):
                continue
            fpath = os.path.join(root, fname)
            parsed = _parse_ossec_xml(fpath)
            if "rules" in root or fname == "zz-rastro_ioa_rules.xml":
                for rule in parsed.findall(".//rule"):
                    rid = rule.attrib.get("id", "").strip()
                    assert rid.isdigit(), f"Non-numeric rule id '{rid}' in {fpath}"
                    assert rid not in seen_rule_ids, f"Duplicate rule ID {rid} in {fpath} and {seen_rule_ids[rid]}"
                    seen_rule_ids[rid] = fpath

    assert len(seen_rule_ids) >= 20
