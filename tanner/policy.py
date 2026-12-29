"""Classify observations independently of permissions to produce a response."""
from urllib.parse import parse_qsl, unquote

from tanner.emulators.cmd_exec import CmdExecEmulator
from tanner.emulators.crlf import CRLFEmulator
from tanner.emulators.lfi import LfiEmulator
from tanner.emulators.php_code_injection import PHPCodeInjection
from tanner.emulators.php_object_injection import PHPObjectInjection
from tanner.emulators.rfi import RfiEmulator
from tanner.emulators.sqli import SqliEmulator
from tanner.emulators.template_injection import TemplateInjection
from tanner.emulators.xss import XssEmulator
from tanner.emulators.xxe_injection import XXEInjection

SCANNERS = (CmdExecEmulator, CRLFEmulator, LfiEmulator, PHPCodeInjection,
            PHPObjectInjection, RfiEmulator, SqliEmulator, TemplateInjection,
            XssEmulator, XXEInjection)


def recognized_fields(data):
    query = parse_qsl(data["path"].partition("?")[2], keep_blank_values=True)
    for source, fields in (("query", query), ("form", data.get("post_data", {}).items()),
                           ("cookie", data.get("cookies", {}).items())):
        for field, value in fields:
            if not isinstance(value, str) or not value:
                continue
            for scanner in SCANNERS:
                result = scanner.scan(value)
                if result:
                    yield result["name"], field, source, value


def classify(data):
    return [dict(name=name, field=field, source=source)
            for name, field, source, _ in recognized_fields(data)]


async def text_preview(route, data):
    fields = parse_qsl(data["path"].partition("?")[2], keep_blank_values=True)
    inputs = route["query_fields"]
    values = [value for field, value in fields if field in inputs]
    preview = "\n".join(values)
    emulator = None
    if "xss" in route["emulators"]:
        matches = [dict(id=field, value=value) for name, field, source, value in recognized_fields(data)
                   if name == "xss" and field in inputs and source == "query"]
        if matches:
            result = await XssEmulator().handle(matches, None)
            preview = result["value"]
            emulator = "xss"
    # Keep the original text member for sensors using the first preview contract.
    return dict(handler="text-preview", text=preview, body={"text": preview}, emulator=emulator)


HANDLERS = {
    "text-preview": (text_preview, {"GET", "HEAD"}, {"xss"}),
}


def valid_decision_request(data):
    """Check fields consumed by route selection and classification before dispatch."""
    if not isinstance(data, dict):
        return False
    try:
        for key in ("application_profile", "method", "path"):
            value = data.get(key)
            if not isinstance(value, str) or not value.strip():
                return False
            value.encode("utf-8")
        for key in ("post_data", "cookies"):
            fields = data.get(key, {})
            if not isinstance(fields, dict):
                return False
            for value in fields.values():
                if not isinstance(value, str):
                    return False
                value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return data["path"].startswith("/")


async def decide(routes, data):
    path = unquote(data["path"].partition("?")[0])
    route = routes.get(path)
    if (data.get("application_profile") != "snapshot-v1" or not route
            or data.get("method") not in route["methods"]):
        return None
    handler, _, _ = HANDLERS[route["handler"]]
    return await handler(route, data)
