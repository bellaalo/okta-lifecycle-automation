from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_readme_states_the_demo_boundary_and_oauth_preference():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    lowered = text.lower()
    assert "developer org" in lowered
    assert "reference" in lowered
    assert "SSWS" in text
    assert "private_key_jwt" in text
    assert "okta.users.manage" in text
    assert "```mermaid" in text


def test_diagram_and_scim_notes_exist():
    flow = (ROOT / "docs" / "jml-flow.md").read_text(encoding="utf-8")
    scim = (ROOT / "docs" / "scim.md").read_text(encoding="utf-8")
    assert "```mermaid" in flow
    assert "deactivate" in flow.lower()
    assert "userName eq" in scim
    assert "active" in scim


def test_catalog_groups_are_declared_in_terraform():
    catalog = (ROOT / "config" / "role_catalog.json").read_text(encoding="utf-8")
    terraform = "\n".join(
        path.read_text(encoding="utf-8") for path in (ROOT / "terraform").glob("*.tf")
    )
    for name in (
        "JML-Engineering",
        "JML-Finance",
        "JML-People",
        "JML-Contractors",
        "JML-Engineering-App",
        "JML-Engineering-Approvers",
        "JML-Finance-App",
        "JML-People-App",
        "JML-Privileged-Access",
    ):
        assert name in catalog
        assert name in terraform
