import glob
import os
import re

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def _iter_mermaid_blocks():
    md_files = [os.path.join(REPO_ROOT, "README.md")] + sorted(
        glob.glob(os.path.join(REPO_ROOT, "docs", "docs", "*.md"))
    )
    for path in md_files:
        text = open(path, encoding="utf-8").read()
        for idx, block in enumerate(re.findall(r"```mermaid\n(.*?)```", text, flags=re.S), start=1):
            yield path, idx, block


def test_docs_mermaid_blocks_avoid_v11_list_and_newline_bugs():
    """Mermaid v11 fails with 'Unsupported markdown: list' on '1. ' / '- ' inside quotes and renders '\\n' literally."""
    blocks = list(_iter_mermaid_blocks())
    assert len(blocks) >= 20
    list_re = re.compile(r'(?:^|"|<br/?>)\s*(?:\d+[A-Za-z]?[.)]|[-*+])\s', flags=re.M)
    for path, idx, block in blocks:
        assert "\\n" not in block, f"Literal \\n found in {path} mermaid block #{idx}; use <br/> instead"
        m = list_re.search(block)
        assert m is None, f"Mermaid v11 Markdown list prefix {m.group(0)!r} found in {path} block #{idx}"
