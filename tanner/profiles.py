"""Backend route permissions loaded from the same manifest as the sensor."""
import json
from pathlib import Path


from tanner.policy import HANDLERS


def load_emulated_routes(filename):
    if not filename:
        return {}
    profile = json.loads(Path(filename).read_text())
    if profile["type"] != "snapshot-v1":
        raise ValueError("Unsupported application profile")
    routes = profile.get("emulated_routes", {})
    for path, spec in routes.items():
        if (not path.startswith("/") or "?" in path or not isinstance(spec, dict)
                or not isinstance(spec.get("handler"), str) or spec["handler"] not in HANDLERS):
            raise ValueError("Invalid emulated route: " + path)
        _, methods, emulators = HANDLERS[spec["handler"]]
        for key, default, supported in (("methods", ["GET", "HEAD"], methods),
                                        ("emulators", [], emulators),
                                        ("query_fields", ["text"], None)):
            values = spec.setdefault(key, default)
            if (not isinstance(values, list) or (key != "emulators" and not values)
                    or any(not isinstance(v, str) or not v for v in values)
                    or (supported is not None and not set(values) <= supported)):
                raise ValueError("Unsupported " + key + " for " + path)
    return routes
