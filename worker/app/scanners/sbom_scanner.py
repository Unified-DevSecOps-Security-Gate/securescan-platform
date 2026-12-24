from datetime import datetime, timezone
import uuid


def generate_cyclonedx_sbom(project_name: str, dependencies: list[dict[str, str]]) -> dict:
    """
    Generate a CycloneDX 1.5 JSON SBOM for supported build/application artifacts.
    dependencies: list of {"name": "...", "version": "...", "ecosystem": "pypi|npm|generic"}
    """
    components = []
    for dep in dependencies:
        name = dep["name"]
        version = dep.get("version", "0.0.0")
        eco = dep.get("ecosystem", "generic")
        purl = f"pkg:{eco}/{name}@{version}"
        components.append(
            {
                "type": "library",
                "name": name,
                "version": version,
                "purl": purl,
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {"type": "application", "name": project_name},
        },
        "components": components,
    }
