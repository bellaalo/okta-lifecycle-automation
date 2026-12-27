from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIAGRAMS = ROOT / "docs" / "diagrams"


def test_readme_states_the_demo_boundary_and_oauth_preference():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    lowered = text.lower()
    assert "developer org" in lowered
    assert "reference" in lowered
    assert "SSWS" in text
    assert "private_key_jwt" in text
    assert "okta.users.manage" in text
    assert "```mermaid" not in text
    assert "docs/diagrams/jml-overview.png" in text
    assert "docs/diagrams/jml-overview.drawio" in text


def test_diagram_and_scim_notes_exist():
    flow = (ROOT / "docs" / "jml-flow.md").read_text(encoding="utf-8")
    scim = (ROOT / "docs" / "scim.md").read_text(encoding="utf-8")
    assert "```mermaid" not in flow
    assert "diagrams/jml-lifecycle.png" in flow
    assert "diagrams/jml-lifecycle.drawio" in flow
    assert "diagrams/leaver-sequence.png" in flow
    assert "diagrams/leaver-sequence.drawio" in flow
    assert "deactivate" in flow.lower()
    assert "userName eq" in scim
    assert "active" in scim
    assert "diagrams/scim-provisioning.png" in scim
    assert "diagrams/scim-provisioning.drawio" in scim
    for name in (
        "jml-overview",
        "jml-lifecycle",
        "leaver-sequence",
        "scim-provisioning",
    ):
        source = DIAGRAMS / f"{name}.drawio"
        rendered = DIAGRAMS / f"{name}.png"
        assert source.is_file()
        assert rendered.is_file()
        xml = source.read_text(encoding="utf-8")
        assert "mxgraph.office." in xml or "mxgraph.mscae." in xml
        assert "http://" not in xml
        assert "https://" not in xml
        assert rendered.stat().st_size > 10_000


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
