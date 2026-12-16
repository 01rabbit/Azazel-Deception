"""Check the unsigned maintenance scenario's standard and Web-only selections."""

from dataclasses import replace
from pathlib import Path

from azazel_deception.overlay import NEXUS_EMBEDDED_LITE, render_profile
from azazel_deception.package import load_package, require_valid_package


def test_maintenance_profiles():
    root = Path(__file__).resolve().parents[1]
    base = load_package(root / "examples/packages/municipal-maintenance-amd64/package.yaml")
    package = require_valid_package(base)
    standard = next(t for t in package.deployment_tiers if t.tier_id == "standard")
    assert set(standard.include_components) == {"intranet-web", "maintenance-ssh"}
    ssh = next(c for c in package.components if c.component_id == "maintenance-ssh")
    assert not ssh.image.verified
    assert [(s.service, s.port) for s in ssh.surfaces] == [("ssh", 2222)]

    overlay = replace(
        NEXUS_EMBEDDED_LITE,
        base_package_id="municipal-maintenance-amd64",
        base_package_digest="sha256:2fd23b2674d089111b5cafe8f9c9c9837370652560895cc687dae4f332fcf451",
    )
    lite = render_profile(base, overlay)
    assert lite["selection"]["surfaces"] == ["intranet-web-http"]
    assert [c["component_id"] for c in lite["manifest"]["components"]] == ["intranet-web"]
    assert [t["tier_id"] for t in lite["manifest"]["deployment_tiers"]] == ["lite"]
