"""Offline tests for the panel integration (storage, panel.py, bot.py helpers)."""

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def make_cert(directory: str) -> str:
    key = os.path.join(directory, "k.pem")
    cert = os.path.join(directory, "c.pem")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", key, "-out", cert, "-days", "365", "-subj", "/CN=test-node",
        ],
        check=True, capture_output=True,
    )
    return open(cert, encoding="utf-8").read().strip()


# --------------------------------------------------------------------------- #
# 1. storage
# --------------------------------------------------------------------------- #
from storage import Store  # noqa: E402

tmp = tempfile.mkdtemp(prefix="pgpanel-")
st = Store(tmp, 123)
s = st.settings()
assert s["panel_url"] == "" and s["panel_username"] == "" and s["panel_password"] == ""
assert s["panel_core_id"] == 0
assert not st.panel_configured()

st.set_setting("panel_url", "  https://panel.example.com:8000/  ")
st.set_setting("panel_username", " admin ")
st.set_setting("panel_password", " secret pass ")
assert st.panel_configured()
cfg = st.panel_config()
assert cfg == {
    "url": "https://panel.example.com:8000/",
    "username": "admin",
    "password": " secret pass ",
    "core_id": 0,
}, cfg
st.set_setting("panel_core_id", 3)
assert st.panel_config()["core_id"] == 3
for bad in (-1, "x", True):
    try:
        st.set_setting("panel_core_id", bad)
        raise AssertionError(f"accepted bad core id {bad!r}")
    except ValueError:
        pass
try:
    st.set_setting("panel_url", 123)
    raise AssertionError("accepted int url")
except ValueError:
    pass
st.clear_panel()
assert not st.panel_configured() and st.panel_config()["core_id"] == 0

# pending installs persisted across restarts
st.save_last_install(42, {"node_name": "x", "saved_at": 1})
st.save_last_install(43, {"node_name": "y", "saved_at": 2})
assert st.last_installs()[42]["node_name"] == "x"
st.pop_last_install(42)
assert 42 not in st.last_installs() and st.last_installs()[43]["node_name"] == "y"
st.pop_last_install(43)
assert st.last_installs() == {}

# Rebecca panel settings + separate pending install kind
assert st.settings()["rebecca_panel_url"] == ""
assert st.settings()["rebecca_panel_username"] == ""
assert st.settings()["rebecca_panel_password"] == ""
assert not st.rebecca_panel_configured()
st.set_setting("rebecca_panel_url", "  https://rb.example.com:8000/dashboard/  ")
st.set_setting("rebecca_panel_username", " rbadmin ")
st.set_setting("rebecca_panel_password", " p@ss word ")
assert st.rebecca_panel_configured()
assert st.rebecca_panel_config() == {
    "url": "https://rb.example.com:8000/dashboard/",
    "username": "rbadmin",
    "password": " p@ss word ",
}, st.rebecca_panel_config()
for bad in (123, None, ["x"]):
    try:
        st.set_setting("rebecca_panel_password", bad)
        raise AssertionError(f"accepted bad Rebecca password {bad!r}")
    except ValueError:
        pass
st.save_last_install(42, {"node_name": "rb-x", "saved_at": 3}, kind="rebecca")
assert 42 not in st.last_installs()
assert 42 in st.last_installs("rebecca")
assert st.last_installs("rebecca")[42]["node_name"] == "rb-x"
try:
    st.last_installs("unknown")
    raise AssertionError("unknown pending kind should fail")
except ValueError:
    pass
st.pop_last_install(42)
assert 42 in st.last_installs("rebecca")
st.pop_last_install(42, kind="rebecca")
assert st.last_installs("rebecca") == {} and 42 not in st.last_installs()
st.clear_rebecca_panel()
assert not st.rebecca_panel_configured() and st.rebecca_panel_config()["password"] == ""

# legacy settings.json without panel keys keeps working; removed default-port keys are ignored
with open(os.path.join(tmp, "settings.json"), "w", encoding="utf-8") as fh:
    json.dump({
        "default_service_port": 62050,
        "default_api_port": 62051,
        "log_level": "DEBUG",
        "panel_core_id": "junk",
    }, fh)
s = st.settings()
assert s["panel_url"] == "" and s["panel_core_id"] == 0
assert s["rebecca_panel_url"] == "" and s["rebecca_panel_username"] == ""
assert s["rebecca_panel_password"] == ""
assert s["log_level"] == "DEBUG"
assert "default_service_port" not in s and "default_api_port" not in s, s
for removed_key in ("default_service_port", "default_api_port"):
    try:
        st.set_setting(removed_key, 12345)
        raise AssertionError(f"removed setting {removed_key} accepted")
    except KeyError:
        pass
print("STORAGE_OK")

# --------------------------------------------------------------------------- #
# 2. panel URL normalisation
# --------------------------------------------------------------------------- #
from panel import PanelError, PasarGuardPanel, _detail_from_body, normalize_panel_url  # noqa: E402

assert normalize_panel_url("panel.example.com:8000") == "https://panel.example.com:8000"
assert normalize_panel_url("  https://1.2.3.4:8000/ ") == "https://1.2.3.4:8000"
assert normalize_panel_url("http://1.2.3.4:8000/dashboard") == "http://1.2.3.4:8000/dashboard"
assert normalize_panel_url("http://1.2.3.4:8000/dashboard/") == "http://1.2.3.4:8000/dashboard"
assert normalize_panel_url("https://p.example.com/dashboard/?x=1#y") == "https://p.example.com/dashboard"
assert normalize_panel_url("https://p.example.com/api/") == "https://p.example.com"
assert normalize_panel_url("https://p.example.com/login") == "https://p.example.com/login"
for bad in ("", "   ", "ftp://x", "http://", "https://a b"):
    try:
        normalize_panel_url(bad)
        raise AssertionError(f"accepted bad url {bad!r}")
    except ValueError:
        pass
assert _detail_from_body(
    '{"detail":{"name":"Field required","api_key":"Field required"}}'
) == "name: Field required; api_key: Field required"
print("URL_OK")

# --------------------------------------------------------------------------- #
# 3. mock PasarGuard panel
# --------------------------------------------------------------------------- #
CERT = make_cert(tmp)
assert 200 < len(CERT) < 2048, len(CERT)

STATE = {
    "token": "tok-1",
    "logins": 0,
    "cores": [
        {"id": 1, "name": "Default", "type": "xray"},
        {"id": 2, "name": "Extra", "type": "xray"},
    ],
    "nodes": {},
    "next_id": 1,
    "polls": {},
    "creates": [],
    "create_paths": [],
    "force_401_once": False,
    "cores_denied": False,
    "old_core_endpoint": False,
    "updates": [],
    "update_fail": None,
    "node_meta": {},
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        if STATE["force_401_once"]:
            STATE["force_401_once"] = False
            return False
        return self.headers.get("Authorization") == "Bearer " + STATE["token"]

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode()
        if self.path == "/api/admin/token":
            form = parse_qs(raw)
            if (
                form.get("username", [""])[0] == "admin"
                and form.get("password", [""])[0] == "s3cret"
            ):
                STATE["logins"] += 1
                return self._send(200, {"access_token": STATE["token"], "token_type": "bearer"})
            return self._send(401, {"detail": "Incorrect username or password"})
        # Match the live panel: POST /api/nodes is not allowed (405); the
        # create-node route is POST /api/node (singular).
        if self.path == "/api/nodes":
            return self._send(405, {"detail": "Method Not Allowed"})
        if self.path != "/api/node":
            return self._send(404, {"detail": "Not Found"})
        if not self._authed():
            return self._send(401, {"detail": "Could not validate credentials"})
        if self.path == "/api/node":
            data = json.loads(raw)
            STATE["creates"].append(data)
            STATE["create_paths"].append(self.path)
            errors = []
            # mirror panel's NodeCreate validators
            if not isinstance(data.get("name"), str) or not data["name"]:
                errors.append({"loc": ["body", "name"], "msg": "field required"})
            import ipaddress

            try:
                ipaddress.ip_address(data.get("address", ""))
            except ValueError:
                errors.append({"loc": ["body", "address"], "msg": "Invalid address format"})
            for field in ("port", "api_port"):
                if not (isinstance(data.get(field), int) and 1 <= data[field] <= 65535):
                    errors.append({"loc": ["body", field], "msg": "Port must be between 1 and 65535"})
            ca = data.get("server_ca", "")
            if "-----BEGIN CERTIFICATE-----" not in ca or "-----END CERTIFICATE-----" not in ca:
                errors.append({"loc": ["body", "server_ca"], "msg": "Invalid certificate format"})
            if "PRIVATE KEY" in ca:
                errors.append({"loc": ["body", "server_ca"], "msg": "Certificate contains private key material"})
            if len(ca) > 2048:
                errors.append({"loc": ["body", "server_ca"], "msg": "Certificate too large"})
            try:
                uuid.UUID(data.get("api_key", ""))
            except Exception:
                errors.append({"loc": ["body", "api_key"], "msg": "Invalid UUID format for api_key"})
            if data.get("connection_type") not in ("grpc", "rest"):
                errors.append({"loc": ["body", "connection_type"], "msg": "bad connection_type"})
            if not any(c["id"] == data.get("core_config_id") for c in STATE["cores"]):
                errors.append({"loc": ["body", "core_config_id"], "msg": "core not found"})
            if errors:
                return self._send(422, {"detail": errors})
            if any(n["name"] == data["name"] for n in STATE["nodes"].values()):
                return self._send(409, {"detail": f'Node "{data["name"]}" already exists'})
            node_id = STATE["next_id"]
            STATE["next_id"] += 1
            node = {
                "id": node_id,
                "name": data["name"],
                "address": data["address"],
                "port": data["port"],
                "api_port": data["api_port"],
                "status": "connecting",
                "message": "Connecting...",
                "core_config_id": data["core_config_id"],
            }
            STATE["nodes"][node_id] = node
            STATE["node_meta"][node_id] = {
                "server_ca": data["server_ca"],
                "api_key": data["api_key"],
                "connection_type": data["connection_type"],
            }
            STATE["polls"][node_id] = 0
            return self._send(201, node)
        return self._send(404, {"detail": "Not Found"})

    def do_PUT(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode()
        if not (self.path.startswith("/api/node/") and self.path.count("/") == 3):
            return self._send(404, {"detail": "Not Found"})
        if not self._authed():
            return self._send(401, {"detail": "Could not validate credentials"})
        try:
            node_id = int(self.path.rsplit("/", 1)[1])
        except ValueError:
            return self._send(404, {"detail": "Not Found"})
        data = json.loads(raw or "{}")
        STATE["updates"].append({"node_id": node_id, "payload": data})
        fail = STATE["update_fail"]
        if fail is not None:
            status, detail = fail
            return self._send(status, {"detail": detail})
        node = STATE["nodes"].get(node_id)
        if node is None:
            return self._send(404, {"detail": "Node not found"})
        errors = []
        if "name" in data and (not isinstance(data["name"], str) or not data["name"]):
            errors.append({"loc": ["body", "name"], "msg": "name is required"})
        if "address" in data:
            import ipaddress

            try:
                ipaddress.ip_address(data["address"])
            except ValueError:
                errors.append({"loc": ["body", "address"], "msg": "Invalid address format"})
        for field in ("port", "api_port", "keep_alive", "core_config_id"):
            if field in data and not (
                isinstance(data[field], int)
                and not isinstance(data[field], bool)
                and 1 <= data[field] <= 65535
            ):
                errors.append({"loc": ["body", field], "msg": "Invalid integer value"})
        if "server_ca" in data:
            ca = data["server_ca"]
            if not isinstance(ca, str) or "-----BEGIN CERTIFICATE-----" not in ca or "-----END CERTIFICATE-----" not in ca:
                errors.append({"loc": ["body", "server_ca"], "msg": "Invalid certificate format"})
            elif "PRIVATE KEY" in ca:
                errors.append({"loc": ["body", "server_ca"], "msg": "Certificate contains private key material"})
        if "api_key" in data:
            try:
                uuid.UUID(data["api_key"])
            except Exception:
                errors.append({"loc": ["body", "api_key"], "msg": "Invalid UUID format for api_key"})
        if "connection_type" in data and data["connection_type"] not in ("grpc", "rest"):
            errors.append({"loc": ["body", "connection_type"], "msg": "bad connection_type"})
        if "core_config_id" in data and not any(c["id"] == data["core_config_id"] for c in STATE["cores"]):
            errors.append({"loc": ["body", "core_config_id"], "msg": "core not found"})
        if errors:
            return self._send(422, {"detail": errors})
        new_name = data.get("name", node["name"])
        if any(
            n["id"] != node_id and n["name"] == new_name
            for n in STATE["nodes"].values()
        ):
            return self._send(409, {"detail": f'Node "{new_name}" already exists'})
        for field in ("name", "address", "port", "api_port"):
            if field in data:
                node[field] = data[field]
        meta = STATE["node_meta"].setdefault(node_id, {})
        for field in ("server_ca", "api_key", "connection_type"):
            if field in data and data[field] is not None:
                meta[field] = data[field]
        if node.get("status") not in ("disabled", "limited"):
            node["status"] = "connecting"
            node["message"] = "Connecting..."
            STATE["polls"][node_id] = 0
        return self._send(200, node)

    def do_GET(self):
        known = (
            self.path in ("/api/cores/simple", "/api/core/s/simple", "/api/nodes")
            or self.path.startswith("/api/node/")
        )
        if not known:
            return self._send(404, {"detail": "Not Found"})
        if not self._authed():
            return self._send(401, {"detail": "Could not validate credentials"})
        if self.path == "/api/cores/simple":
            if STATE["cores_denied"]:
                return self._send(403, {"detail": "Permission denied: cores.read_simple"})
            if STATE["old_core_endpoint"]:
                return self._send(404, {"detail": "Not Found"})
            return self._send(
                200,
                {"cores": [{"id": c["id"], "name": c["name"]} for c in STATE["cores"]], "total": len(STATE["cores"])},
            )
        if self.path == "/api/core/s/simple":
            if STATE["cores_denied"]:
                return self._send(404, {"detail": "Not Found"})
            return self._send(200, {"cores": STATE["cores"], "total": len(STATE["cores"])})
        if self.path == "/api/nodes":
            nodes = list(STATE["nodes"].values())
            return self._send(200, {"nodes": nodes, "total": len(nodes)})
        if self.path.startswith("/api/node/"):
            node_id = int(self.path.rsplit("/", 1)[1])
            node = STATE["nodes"].get(node_id)
            if not node:
                return self._send(404, {"detail": "Node not found"})
            STATE["polls"][node_id] += 1
            if (
                STATE["polls"][node_id] >= 2
                and node.get("status") not in ("disabled", "limited")
            ):
                node = dict(node, status="connected", message="")
                STATE["nodes"][node_id] = node
            return self._send(200, node)
        return self._send(404, {"detail": "Not Found"})


class PrefixedHandler(Handler):
    """Same mock API, but only reachable under a /dashboard path prefix."""

    def _strip_prefix(self):
        if self.path.startswith("/dashboard/"):
            self.path = self.path[len("/dashboard"):]
        else:
            self.path = "/__not_found__"

    def do_POST(self):
        self._strip_prefix()
        return super().do_POST()

    def do_GET(self):
        self._strip_prefix()
        return super().do_GET()

    def do_PUT(self):
        self._strip_prefix()
        return super().do_PUT()


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
PORT = server.server_address[1]
threading.Thread(target=server.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{PORT}"

prefix_server = ThreadingHTTPServer(("127.0.0.1", 0), PrefixedHandler)
PREFIX_ORIGIN = f"http://127.0.0.1:{prefix_server.server_address[1]}"
threading.Thread(target=prefix_server.serve_forever, daemon=True).start()


async def run_client_tests():
    client = PasarGuardPanel(BASE, "admin", "s3cret", timeout=5)
    assert client.base_url == BASE

    # wrong password -> readable PanelError
    bad = PasarGuardPanel(BASE, "admin", "wrong", timeout=5)
    try:
        await bad.login()
        raise AssertionError("login should fail")
    except PanelError as exc:
        assert exc.status == 401 and "Incorrect username or password" in str(exc), str(exc)

    # wrong password when the saved URL ends in /dashboard
    bad_dash = PasarGuardPanel(BASE + "/dashboard", "admin", "wrong", timeout=5)
    try:
        await bad_dash.login()
        raise AssertionError("login with dashboard URL should fail")
    except PanelError as exc:
        assert exc.status == 401 and "Incorrect username or password" in str(exc), str(exc)

    # /dashboard is preserved, and a root-mounted panel API is found via fallback
    dash = PasarGuardPanel(BASE + "/dashboard/", "admin", "s3cret", timeout=5)
    assert dash.base_url == BASE + "/dashboard"
    assert dash._api_bases == [BASE + "/dashboard", BASE], dash._api_bases
    dash_cores = await dash.list_cores()
    assert [c.id for c in dash_cores] == [1, 2], dash_cores
    assert dash._api_base == BASE, dash._api_base

    # or the whole panel (API included) may live under /dashboard
    prefix_panel = PREFIX_ORIGIN + "/dashboard/"
    prefixed = PasarGuardPanel(prefix_panel, "admin", "s3cret", timeout=5)
    assert prefixed.base_url == PREFIX_ORIGIN + "/dashboard"
    assert prefixed._api_bases == [PREFIX_ORIGIN + "/dashboard", PREFIX_ORIGIN]
    pref_cores = await prefixed.list_cores()
    assert [c.id for c in pref_cores] == [1, 2], pref_cores
    assert prefixed._api_base == PREFIX_ORIGIN + "/dashboard", prefixed._api_base

    # a URL saved without /dashboard (old version) also finds a path-prefixed panel
    healed = PasarGuardPanel(PREFIX_ORIGIN, "admin", "s3cret", timeout=5)
    assert healed._api_bases == [PREFIX_ORIGIN, PREFIX_ORIGIN + "/dashboard"]
    healed_cores = await healed.list_cores()
    assert [c.id for c in healed_cores] == [1, 2], healed_cores
    assert healed._api_base == PREFIX_ORIGIN + "/dashboard", healed._api_base

    # normal flow
    cores = await client.list_cores()
    assert [c.id for c in cores] == [1, 2], cores
    assert cores[0].name == "Default"

    key = str(uuid.uuid4())
    node = await client.create_node(
        name="de1", address="1.2.3.4", port=62050, api_port=62051,
        server_ca=CERT, api_key=key, core_config_id=1,
    )
    assert node.id == 1 and node.status == "connecting", node
    assert STATE["create_paths"][-1] == "/api/node"
    sent = STATE["creates"][-1]
    assert sent["connection_type"] == "grpc" and sent["core_config_id"] == 1
    assert sent["keep_alive"] == 60 and sent["usage_coefficient"] == 1.0
    assert sent["server_ca"] == CERT and sent["api_key"] == key

    # duplicate name -> 409 surfaced
    try:
        await client.create_node(
            name="de1", address="1.2.3.4", port=62050, api_port=62051,
            server_ca=CERT, api_key=key, core_config_id=1,
        )
        raise AssertionError("duplicate should fail")
    except PanelError as exc:
        assert exc.status == 409 and "already exists" in exc.detail, (exc.status, exc.detail)

    # invalid cert -> 422 detail is readable
    try:
        await client.create_node(
            name="de2", address="1.2.3.4", port=62050, api_port=62051,
            server_ca="not a cert", api_key=key, core_config_id=1,
        )
        raise AssertionError("bad cert should fail")
    except PanelError as exc:
        assert exc.status in (400, 422) and "server_ca" in str(exc), str(exc)

    # automatic core resolution: caller passes no core_config_id at all
    before_next = STATE["next_id"]
    auto_client = PasarGuardPanel(BASE, "admin", "s3cret", timeout=5)
    auto_node = await auto_client.create_node(
        name="auto1", address="1.2.3.4", port=62050, api_port=62051,
        server_ca=CERT, api_key=str(uuid.uuid4()),
    )
    assert auto_node.name == "auto1" and auto_node.core_config_id == 1, auto_node
    assert STATE["create_paths"][-1] == "/api/node"
    assert auto_client._core_config_id == 1
    STATE["nodes"].pop(auto_node.id, None)
    STATE["next_id"] = before_next

    # wait_connected polls until connected
    final = await client.wait_connected(1, timeout=10)
    assert final is not None and final.status == "connected", final

    # expired/invalid token triggers a transparent re-login
    STATE["force_401_once"] = True
    before = STATE["logins"]
    cores2 = await client.list_cores()
    assert [c.id for c in cores2] == [1, 2]
    assert STATE["logins"] == before + 1

    # connection refused -> readable PanelError
    dead = PasarGuardPanel("http://127.0.0.1:1", "admin", "s3cret", timeout=3)
    try:
        await dead.login()
        raise AssertionError("dead port should fail")
    except PanelError as exc:
        assert "اتصال به پنل برقرار نشد" in str(exc), str(exc)

    # list_nodes reports core_config_id
    nodes = await client.list_nodes()
    assert len(nodes) == 1 and nodes[0].name == "de1"
    assert nodes[0].core_config_id == 1, nodes[0].core_config_id

    # older panels without /api/cores/simple still work via /api/core/s/simple
    STATE["old_core_endpoint"] = True
    old_client = PasarGuardPanel(BASE, "admin", "s3cret", timeout=5)
    old_cores = await old_client.list_cores()
    assert [c.id for c in old_cores] == [1, 2], old_cores
    assert old_cores[0].name == "Default" and old_cores[0].type == "xray"
    STATE["old_core_endpoint"] = False

    # restricted admin (403 cores.read_simple) can still infer cores from nodes
    STATE["cores_denied"] = True
    denied = PasarGuardPanel(BASE, "admin", "s3cret", timeout=5)
    try:
        await denied.list_cores()
        raise AssertionError("denied core list should raise")
    except PanelError as exc:
        assert exc.status == 403 and "cores.read_simple" in str(exc), (exc.status, str(exc))
    inferred_ids = await denied.infer_core_ids()
    assert inferred_ids == [1], inferred_ids
    STATE["cores_denied"] = False

    # --- modify_node: PUT /api/node/{id} updates in place and preserves core ---
    saved_node1 = dict(STATE["nodes"][1])
    saved_meta1 = dict(STATE["node_meta"][1])
    saved_next = STATE["next_id"]
    created_ids = []
    try:
        updates_before = len(STATE["updates"])
        new_key = str(uuid.uuid4())
        updated = await client.modify_node(
            1,
            name="de1-new",
            address="5.6.7.8",
            port=62060,
            api_port=62061,
            server_ca=CERT,
            api_key=new_key,
            connection_type="grpc",
        )
        assert len(STATE["updates"]) == updates_before + 1
        request = STATE["updates"][-1]
        assert request["node_id"] == 1, request
        assert request["payload"] == {
            "name": "de1-new",
            "address": "5.6.7.8",
            "port": 62060,
            "api_port": 62061,
            "server_ca": CERT,
            "api_key": new_key,
            "connection_type": "grpc",
        }, request
        assert "core_config_id" not in request["payload"], request
        assert "keep_alive" not in request["payload"], request
        assert STATE["nodes"][1]["core_config_id"] == 1
        assert STATE["node_meta"][1] == {
            "server_ca": CERT,
            "api_key": new_key,
            "connection_type": "grpc",
        }, STATE["node_meta"][1]
        assert updated.id == 1 and updated.name == "de1-new", updated
        assert updated.address == "5.6.7.8", updated
        assert updated.port == 62060 and updated.api_port == 62061, updated
        assert updated.core_config_id == 1 and updated.status == "connecting", updated
        assert "server_ca" not in updated.raw, updated.raw
        final_updated = await client.wait_connected(1, timeout=10)
        assert final_updated is not None and final_updated.status == "connected", final_updated

        # empty update is rejected locally and never reaches the panel
        updates_before = len(STATE["updates"])
        try:
            await client.modify_node(1)
            raise AssertionError("empty modify_node should fail")
        except PanelError as exc:
            assert "تغییری" in str(exc), str(exc)
        assert len(STATE["updates"]) == updates_before

        # expired token -> re-login and retry PUT transparently
        STATE["force_401_once"] = True
        logins_before = STATE["logins"]
        retried = await client.modify_node(1, name="de1-auth")
        assert retried.name == "de1-auth", retried
        assert STATE["logins"] == logins_before + 1
        assert len(STATE["updates"]) == updates_before + 1

        # 404 for a missing node
        try:
            await client.modify_node(999, name="missing")
            raise AssertionError("missing node update should fail")
        except PanelError as exc:
            assert exc.status == 404, (exc.status, str(exc))

        # 409 duplicate name is surfaced with detail
        dup_node = await client.create_node(
            name="de2",
            address="1.2.3.4",
            port=62050,
            api_port=62051,
            server_ca=CERT,
            api_key=str(uuid.uuid4()),
        )
        created_ids.append(dup_node.id)
        try:
            await client.modify_node(1, name="de2")
            raise AssertionError("duplicate update should fail")
        except PanelError as exc:
            assert exc.status == 409 and "already exists" in exc.detail, (
                exc.status,
                exc.detail,
                str(exc),
            )

        # 422 validation errors include the rejected field name
        for kwargs, field in (
            ({"port": 0}, "port"),
            ({"address": "not-an-ip"}, "address"),
            ({"server_ca": "not a cert"}, "server_ca"),
            ({"api_key": "not-a-uuid"}, "api_key"),
        ):
            try:
                await client.modify_node(1, **kwargs)
                raise AssertionError(f"invalid update {kwargs} should fail")
            except PanelError as exc:
                assert exc.status == 422 and field in str(exc), (exc.status, str(exc))

        # disabled status is not flipped to connecting by the panel or the client
        STATE["nodes"][1]["status"] = "disabled"
        disabled_node = await client.modify_node(1, name="de1-disabled")
        assert disabled_node.id == 1 and disabled_node.name == "de1-disabled", disabled_node
        assert disabled_node.status == "disabled", disabled_node
        assert STATE["nodes"][1]["core_config_id"] == 1
    finally:
        for created_id in created_ids:
            STATE["nodes"].pop(created_id, None)
            STATE["node_meta"].pop(created_id, None)
            STATE["polls"].pop(created_id, None)
        STATE["nodes"][1] = saved_node1
        STATE["node_meta"][1] = saved_meta1
        STATE["polls"][1] = 0
        STATE["next_id"] = saved_next
        STATE["force_401_once"] = False
    print("CLIENT_OK")


asyncio.run(run_client_tests())
prefix_server.shutdown()

# --------------------------------------------------------------------------- #
# 3b. mock Rebecca panel + client
# --------------------------------------------------------------------------- #
RB_PENDING_KEY = open(os.path.join(tmp, "k.pem"), encoding="utf-8").read().strip()
RB_STATE = {
    "token": "rb-tok-1",
    "logins": 0,
    "nodes": {},
    "next_id": 1,
    "polls": {},
    "creates": [],
    "force_401_once": False,
    "denied": False,
    "cert_new_fail": False,
    "cert_new_malformed": False,
    "cert_new_creates": 0,
    "pending": {},
    "pending_next_id": 1,
    "created_certs": {},
    "updates": [],
    "update_fail": None,
}


class RebeccaHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        if RB_STATE["force_401_once"]:
            RB_STATE["force_401_once"] = False
            return False
        return self.headers.get("Authorization") == "Bearer " + RB_STATE["token"]

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode()
        if self.path == "/api/admin/token":
            ctype = (self.headers.get("Content-Type") or "").lower()
            if "json" in ctype:
                data = json.loads(raw or "{}")
                username = data.get("username", "")
                password = data.get("password", "")
            else:
                form = parse_qs(raw)
                username = form.get("username", [""])[0]
                password = form.get("password", [""])[0]
            if username == "admin" and password == "rb-secret":
                RB_STATE["logins"] += 1
                return self._send(
                    200, {"access_token": RB_STATE["token"], "token_type": "bearer"}
                )
            return self._send(401, {"detail": "Incorrect username or password"})
        if self.path not in ("/api/node", "/api/node/certificate/new"):
            return self._send(404, {"detail": "not found"})
        if not self._authed():
            return self._send(401, {"detail": "Could not validate credentials"})
        if RB_STATE["denied"]:
            return self._send(403, {"detail": "Permission denied"})
        if self.path == "/api/node/certificate/new":
            if RB_STATE["cert_new_fail"]:
                return self._send(500, {"detail": "internal server error"})
            if RB_STATE["cert_new_malformed"]:
                return self._send(200, {"certificate": CERT})
            RB_STATE["cert_new_creates"] += 1
            token = f"pnd-{RB_STATE['pending_next_id']}"
            RB_STATE["pending_next_id"] += 1
            RB_STATE["pending"][token] = {
                "certificate": CERT,
                "certificate_key": RB_PENDING_KEY,
                "expires_at": time.time() + 1800,
            }
            return self._send(
                200,
                {
                    "certificate": CERT,
                    "certificate_key": RB_PENDING_KEY,
                    "certificate_token": token,
                },
            )
        data = json.loads(raw or "{}")
        RB_STATE["creates"].append(data)
        errors = []
        if not isinstance(data.get("name"), str) or not data["name"].strip():
            errors.append({"loc": ["body", "name"], "msg": "name is required"})
        if not isinstance(data.get("address"), str) or not data["address"].strip():
            errors.append({"loc": ["body", "address"], "msg": "address is required"})
        for field in ("port", "control_port", "api_port"):
            val = data.get(field)
            if not (isinstance(val, int) and not isinstance(val, bool) and 1 <= val <= 65535):
                errors.append(
                    {"loc": ["body", field], "msg": "Port must be between 1 and 65535"}
                )
        token_raw = data.get("certificate_token")
        token = token_raw.strip() if isinstance(token_raw, str) else ""
        if not token:
            cert = data.get("certificate", "")
            key = data.get("certificate_key", "")
            if not isinstance(cert, str) or "-----BEGIN CERTIFICATE-----" not in cert:
                errors.append({"loc": ["body", "certificate"], "msg": "certificate invalid"})
            if not isinstance(key, str) or "PRIVATE KEY" not in key:
                errors.append({"loc": ["body", "certificate_key"], "msg": "certificate key invalid"})
        coeff = data.get("usage_coefficient")
        if not isinstance(coeff, (int, float)) or isinstance(coeff, bool) or coeff < 0:
            errors.append({"loc": ["body", "usage_coefficient"], "msg": "invalid usage"})
        if errors:
            return self._send(422, {"detail": errors})
        if any(n["name"] == data["name"] for n in RB_STATE["nodes"].values()):
            return self._send(409, {"detail": f'Node "{data["name"]}" already exists'})
        if token:
            pending = RB_STATE["pending"].get(token)
            if pending is None or pending["expires_at"] <= time.time():
                RB_STATE["pending"].pop(token, None)
                return self._send(
                    400, {"detail": "certificate token expired or not found"}
                )
            cert = pending["certificate"]
            key = pending["certificate_key"]
        else:
            cert = data.get("certificate", "")
            key = data.get("certificate_key", "")
        node_id = RB_STATE["next_id"]
        RB_STATE["next_id"] += 1
        node = {
            "id": node_id,
            "name": data["name"],
            "address": data["address"],
            "port": data["port"],
            "control_port": data["control_port"],
            "api_port": data["api_port"],
            "usage_coefficient": data.get("usage_coefficient"),
            "proxy_enabled": bool(data.get("proxy_enabled")),
            "status": "connecting",
            "message": "Connecting...",
        }
        RB_STATE["nodes"][node_id] = node
        RB_STATE["polls"][node_id] = 0
        RB_STATE["created_certs"][node_id] = (cert, key)
        if token:
            RB_STATE["pending"].pop(token, None)
        return self._send(200, node)

    def do_GET(self):
        if self.path not in ("/api/nodes",) and not self.path.startswith("/api/node/"):
            return self._send(404, {"detail": "not found"})
        if not self._authed():
            return self._send(401, {"detail": "Could not validate credentials"})
        if RB_STATE["denied"]:
            return self._send(403, {"detail": "Permission denied"})
        if self.path == "/api/nodes":
            items = []
            for saved in RB_STATE["nodes"].values():
                item = dict(saved)
                cert_pair = RB_STATE["created_certs"].get(saved["id"])
                if cert_pair:
                    item["node_certificate"] = cert_pair[0]
                    item["node_certificate_key"] = cert_pair[1]
                items.append(item)
            return self._send(200, items)
        node_id = int(self.path.rsplit("/", 1)[1])
        node = RB_STATE["nodes"].get(node_id)
        if not node:
            return self._send(404, {"detail": "not found"})
        RB_STATE["polls"][node_id] += 1
        if RB_STATE["polls"][node_id] >= 2:
            node = dict(node, status="connected", message="")
            RB_STATE["nodes"][node_id] = node
        return self._send(200, node)

    def do_PUT(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode()
        if not (self.path.startswith("/api/node/") and self.path.count("/") == 3):
            return self._send(404, {"detail": "not found"})
        if not self._authed():
            return self._send(401, {"detail": "Could not validate credentials"})
        if RB_STATE["denied"]:
            return self._send(403, {"detail": "Permission denied"})
        try:
            node_id = int(self.path.rsplit("/", 1)[1])
        except ValueError:
            return self._send(404, {"detail": "not found"})
        data = json.loads(raw or "{}")
        RB_STATE["updates"].append({"node_id": node_id, "payload": data})
        fail = RB_STATE["update_fail"]
        if fail is not None:
            status, detail = fail
            return self._send(status, {"detail": detail})
        node = RB_STATE["nodes"].get(node_id)
        if node is None:
            return self._send(404, {"detail": "not found"})
        errors = []
        if "name" in data and (not isinstance(data["name"], str) or not data["name"].strip()):
            errors.append({"loc": ["body", "name"], "msg": "name is required"})
        if "address" in data and (
            not isinstance(data["address"], str) or not data["address"].strip()
        ):
            errors.append({"loc": ["body", "address"], "msg": "address is required"})
        for field in ("port", "control_port", "api_port"):
            if field in data and not (
                isinstance(data[field], int)
                and not isinstance(data[field], bool)
                and 1 <= data[field] <= 65535
            ):
                errors.append(
                    {"loc": ["body", field], "msg": "Port must be between 1 and 65535"}
                )
        if errors:
            return self._send(422, {"detail": errors})
        new_name = data.get("name", node["name"])
        if any(
            n["id"] != node_id and n["name"] == new_name
            for n in RB_STATE["nodes"].values()
        ):
            return self._send(409, {"detail": f'Node "{new_name}" already exists'})
        connection_changed = False
        if "address" in data:
            if data["address"] != node["address"]:
                connection_changed = True
            node["address"] = data["address"]
        if "port" in data:
            if data["port"] != node["port"]:
                connection_changed = True
            node["port"] = data["port"]
        if "control_port" in data:
            if data["control_port"] != node["port"]:
                connection_changed = True
            node["port"] = data["control_port"]
            node["control_port"] = data["control_port"]
        if "api_port" in data:
            if data["api_port"] != node["api_port"]:
                connection_changed = True
            node["api_port"] = data["api_port"]
        if "name" in data:
            node["name"] = data["name"]
        if (
            connection_changed
            and node.get("status") not in ("disabled", "limited")
        ):
            node["status"] = "connecting"
            node["message"] = "Connecting..."
            RB_STATE["polls"][node_id] = 0
        response = dict(node)
        cert_pair = RB_STATE["created_certs"].get(node_id)
        if cert_pair:
            # The live PUT response includes the stored public certificate but
            # omits node_certificate_key (omitempty on NodeResponse).
            response["node_certificate"] = cert_pair[0]
        return self._send(200, response)


class PrefixedRebeccaHandler(RebeccaHandler):
    def _strip_prefix(self):
        if self.path.startswith("/dashboard/"):
            self.path = self.path[len("/dashboard"):]
        else:
            self.path = "/__not_found__"

    def do_POST(self):
        self._strip_prefix()
        return super().do_POST()

    def do_GET(self):
        self._strip_prefix()
        return super().do_GET()

    def do_PUT(self):
        self._strip_prefix()
        return super().do_PUT()


rb_server = ThreadingHTTPServer(("127.0.0.1", 0), RebeccaHandler)
BASE_RB = f"http://127.0.0.1:{rb_server.server_address[1]}"
threading.Thread(target=rb_server.serve_forever, daemon=True).start()

rb_prefix_server = ThreadingHTTPServer(("127.0.0.1", 0), PrefixedRebeccaHandler)
RB_PREFIX_ORIGIN = f"http://127.0.0.1:{rb_prefix_server.server_address[1]}"
threading.Thread(target=rb_prefix_server.serve_forever, daemon=True).start()

from rebecca_panel import RebeccaPanel, RebeccaPanelNode  # noqa: E402


async def run_rebecca_client_tests():
    client = RebeccaPanel(BASE_RB, "admin", "rb-secret", timeout=5)
    assert client.base_url == BASE_RB

    # wrong password -> readable PanelError
    bad = RebeccaPanel(BASE_RB, "admin", "wrong", timeout=5)
    try:
        await bad.login()
        raise AssertionError("Rebecca login should fail")
    except PanelError as exc:
        assert exc.status == 401 and "Incorrect username or password" in str(exc), str(exc)
        assert "Rebecca" in str(exc), str(exc)
    # wrong password when the saved URL ends in /dashboard also reports auth error
    bad_dash = RebeccaPanel(BASE_RB + "/dashboard", "admin", "wrong", timeout=5)
    try:
        await bad_dash.login()
        raise AssertionError("Rebecca login with dashboard URL should fail")
    except PanelError as exc:
        assert exc.status == 401 and "Incorrect username or password" in str(exc), str(exc)

    # /dashboard is preserved, and a root-mounted API is found via fallback
    dash = RebeccaPanel(BASE_RB + "/dashboard/", "admin", "rb-secret", timeout=5)
    assert dash.base_url == BASE_RB + "/dashboard"
    assert dash._api_bases == [BASE_RB + "/dashboard", BASE_RB], dash._api_bases
    token = await dash.login()
    assert token == RB_STATE["token"] and dash._api_base == BASE_RB, dash._api_base

    # or the whole panel (API included) may live under /dashboard
    prefixed = RebeccaPanel(RB_PREFIX_ORIGIN + "/dashboard/", "admin", "rb-secret", timeout=5)
    assert prefixed.base_url == RB_PREFIX_ORIGIN + "/dashboard"
    assert prefixed._api_bases == [RB_PREFIX_ORIGIN + "/dashboard", RB_PREFIX_ORIGIN]
    assert await prefixed.login() == RB_STATE["token"]
    assert prefixed._api_base == RB_PREFIX_ORIGIN + "/dashboard", prefixed._api_base
    # an old URL saved without /dashboard heals to the path-prefixed API
    healed = RebeccaPanel(RB_PREFIX_ORIGIN, "admin", "rb-secret", timeout=5)
    assert healed._api_bases == [RB_PREFIX_ORIGIN, RB_PREFIX_ORIGIN + "/dashboard"]
    assert await healed.login() == RB_STATE["token"]
    assert healed._api_base == RB_PREFIX_ORIGIN + "/dashboard", healed._api_base

    # empty list endpoint returns a JSON array
    assert await client.list_nodes() == []

    # create_node sends the node certificate + key and no core fields
    rb_key = "-----BEGIN PRIVATE KEY-----\nRBTESTKEY\n-----END PRIVATE KEY-----\n"
    node = await client.create_node(
        name="rb1", address="1.2.3.4", port=62050, api_port=62051,
        certificate=CERT, certificate_key=rb_key,
    )
    assert node.id == 1 and node.status == "connecting", node
    assert node.name == "rb1" and node.address == "1.2.3.4", node
    assert node.service_port == 62050 and node.api_port == 62051, node
    sent = RB_STATE["creates"][-1]
    assert sent["name"] == "rb1" and sent["address"] == "1.2.3.4"
    assert sent["port"] == 62050 and sent["control_port"] == 62050
    assert sent["api_port"] == 62051
    assert sent["certificate"] == CERT and sent["certificate_key"] == rb_key.strip()
    assert sent["usage_coefficient"] == 1.0 and sent["proxy_enabled"] is False
    assert "core_config_id" not in sent and "core_id" not in sent, sent

    # duplicate name -> 409 surfaced
    try:
        await client.create_node(
            name="rb1", address="1.2.3.4", port=62050, api_port=62051,
            certificate=CERT, certificate_key=rb_key,
        )
        raise AssertionError("duplicate Rebecca node should fail")
    except PanelError as exc:
        assert exc.status == 409 and "already exists" in exc.detail, (exc.status, exc.detail)

    # missing cert/key rejected before hitting the panel
    creates_before = len(RB_STATE["creates"])
    try:
        await client.create_node(
            name="rb-nokey", address="1.2.3.4", port=62050, api_port=62051,
            certificate=CERT, certificate_key="",
        )
        raise AssertionError("empty key should fail")
    except PanelError as exc:
        assert "کلید" in str(exc) or "گواهی" in str(exc), str(exc)
    assert len(RB_STATE["creates"]) == creates_before

    # wait_connected polls until connected
    final = await client.wait_connected(1, timeout=10)
    assert final is not None and final.status == "connected", final

    # list_nodes handles the JSON array response
    nodes = await client.list_nodes()
    assert len(nodes) == 1 and isinstance(nodes[0], RebeccaPanelNode), nodes
    assert nodes[0].name == "rb1" and nodes[0].status == "connected", nodes[0]

    # expired/invalid token triggers a transparent re-login
    RB_STATE["force_401_once"] = True
    before = RB_STATE["logins"]
    got = await client.get_node(1)
    assert got is not None and got.name == "rb1", got
    assert RB_STATE["logins"] == before + 1

    # permission error is surfaced readable
    RB_STATE["denied"] = True
    try:
        try:
            await client.list_nodes()
            raise AssertionError("denied list should fail")
        except PanelError as exc:
            assert exc.status == 403 and "Permission denied" in str(exc), (exc.status, str(exc))
    finally:
        RB_STATE["denied"] = False

    # connection refused -> readable PanelError
    dead = RebeccaPanel("http://127.0.0.1:1", "admin", "rb-secret", timeout=3)
    try:
        await dead.login()
        raise AssertionError("dead Rebecca port should fail")
    except PanelError as exc:
        assert "اتصال به پنل Rebecca برقرار نشد" in str(exc), str(exc)

    # --- pending certificate + certificate_token registration ---
    pending = await client.create_pending_certificate()
    assert pending.certificate == CERT and pending.certificate_key == RB_PENDING_KEY, pending
    assert pending.certificate_token.startswith("pnd-"), pending
    tok = pending.certificate_token
    assert RB_STATE["pending"][tok]["certificate"] == CERT
    tok_node = await client.create_node(
        name="rb-token", address="1.2.3.4", port=62050, api_port=62051,
        certificate_token=tok,
    )
    assert tok_node.name == "rb-token" and tok_node.status == "connecting", tok_node
    sent = RB_STATE["creates"][-1]
    assert sent["certificate_token"] == tok, sent
    assert "certificate" not in sent and "certificate_key" not in sent, sent
    assert tok not in RB_STATE["pending"]
    assert RB_STATE["created_certs"][tok_node.id] == (CERT, RB_PENDING_KEY)
    # a consumed token is rejected with 400
    creates_before = len(RB_STATE["creates"])
    try:
        await client.create_node(
            name="rb-token2", address="1.2.3.4", port=62050, api_port=62052,
            certificate_token=tok,
        )
        raise AssertionError("consumed token should fail")
    except PanelError as exc:
        assert exc.status == 400 and "expired or not found" in str(exc), (exc.status, str(exc))
    assert len(RB_STATE["creates"]) == creates_before + 1
    # expired pending token -> 400 and pending entry removed
    pending2 = await client.create_pending_certificate()
    tok2 = pending2.certificate_token
    RB_STATE["pending"][tok2]["expires_at"] = time.time() - 1
    try:
        await client.create_node(
            name="rb-token3", address="1.2.3.4", port=62050, api_port=62053,
            certificate_token=tok2,
        )
        raise AssertionError("expired token should fail")
    except PanelError as exc:
        assert exc.status == 400 and "expired or not found" in str(exc), (exc.status, str(exc))
    assert tok2 not in RB_STATE["pending"]
    # blank token still requires cert/key and fails before hitting the panel
    creates_before = len(RB_STATE["creates"])
    try:
        await client.create_node(
            name="rb-empty", address="1.2.3.4", port=62050, api_port=62054,
            certificate="", certificate_key="", certificate_token="  ",
        )
        raise AssertionError("empty token/cert/key should fail")
    except PanelError as exc:
        assert "گواهی" in str(exc) or "کلید" in str(exc), str(exc)
    assert len(RB_STATE["creates"]) == creates_before
    # certificate/new failures: HTTP 500 and malformed body
    RB_STATE["cert_new_fail"] = True
    try:
        try:
            await client.create_pending_certificate()
            raise AssertionError("certificate/new 500 should fail")
        except PanelError as exc:
            assert exc.status == 500 and "internal server error" in str(exc), (exc.status, str(exc))
    finally:
        RB_STATE["cert_new_fail"] = False
    RB_STATE["cert_new_malformed"] = True
    try:
        try:
            await client.create_pending_certificate()
            raise AssertionError("malformed certificate/new should fail")
        except PanelError as exc:
            assert "گواهی موقت" in str(exc), str(exc)
    finally:
        RB_STATE["cert_new_malformed"] = False

    # --- update_node: PUT /api/node/{id}, no cert/key fields, cert pair untouched ---
    import copy as _copy

    saved_rb_nodes = _copy.deepcopy(RB_STATE["nodes"])
    saved_rb_polls = _copy.deepcopy(RB_STATE["polls"])
    saved_rb_certs = _copy.deepcopy(RB_STATE["created_certs"])
    saved_rb_next = RB_STATE["next_id"]
    created_rb_ids = []
    try:
        # list_nodes exposes the node certificate pair returned by the live API
        listed = await client.list_nodes()
        listed_1 = next(n for n in listed if n.id == 1)
        assert listed_1.certificate == CERT, listed_1.certificate[:80]
        assert listed_1.certificate_key == rb_key.strip(), listed_1.certificate_key[:80]
        assert listed_1.service_port == 62050 and listed_1.api_port == 62051, listed_1

        updates_before = len(RB_STATE["updates"])
        updated = await client.update_node(
            1, name="rb1-new", address="5.6.7.8", port=62060, api_port=62061
        )
        assert len(RB_STATE["updates"]) == updates_before + 1
        request = RB_STATE["updates"][-1]
        assert request["node_id"] == 1, request
        assert request["payload"] == {
            "name": "rb1-new",
            "address": "5.6.7.8",
            "port": 62060,
            "control_port": 62060,
            "api_port": 62061,
        }, request
        for forbidden in ("certificate", "certificate_key", "node_certificate", "node_certificate_key"):
            assert forbidden not in request["payload"], request
        assert RB_STATE["created_certs"][1] == (CERT, rb_key.strip())
        assert updated.id == 1 and updated.name == "rb1-new", updated
        assert updated.address == "5.6.7.8", updated
        assert updated.service_port == 62060 and updated.api_port == 62061, updated
        assert updated.status == "connecting", updated
        assert updated.certificate == CERT, updated.certificate[:80]
        assert updated.certificate_key == "", updated.certificate_key
        final_updated = await client.wait_connected(1, timeout=10)
        assert final_updated is not None and final_updated.status == "connected", final_updated

        # empty update rejected locally without PUT
        updates_before = len(RB_STATE["updates"])
        try:
            await client.update_node(1)
            raise AssertionError("empty update_node should fail")
        except PanelError as exc:
            assert "تغییری" in str(exc), str(exc)
        assert len(RB_STATE["updates"]) == updates_before

        # 401 -> transparent re-login and retry
        RB_STATE["force_401_once"] = True
        logins_before = RB_STATE["logins"]
        retried = await client.update_node(1, name="rb1-auth")
        assert retried.name == "rb1-auth", retried
        assert RB_STATE["logins"] == logins_before + 1
        assert len(RB_STATE["updates"]) == updates_before + 1

        # 404 missing node
        try:
            await client.update_node(999, name="missing")
            raise AssertionError("missing Rebecca node update should fail")
        except PanelError as exc:
            assert exc.status == 404, (exc.status, str(exc))

        # 409 duplicate name
        dup = await client.create_node(
            name="rb2",
            address="1.2.3.4",
            port=62050,
            api_port=62051,
            certificate=CERT,
            certificate_key=rb_key,
        )
        created_rb_ids.append(dup.id)
        try:
            await client.update_node(1, name="rb2")
            raise AssertionError("duplicate Rebecca update should fail")
        except PanelError as exc:
            assert exc.status == 409 and "already exists" in exc.detail, (
                exc.status,
                exc.detail,
                str(exc),
            )

        # 422 validation errors
        for kwargs, field in (
            ({"port": 0}, "port"),
            ({"port": 70000}, "port"),
            ({"name": "   "}, "name"),
            ({"address": ""}, "address"),
        ):
            try:
                await client.update_node(1, **kwargs)
                raise AssertionError(f"invalid Rebecca update {kwargs} should fail")
            except PanelError as exc:
                assert exc.status == 422 and field in str(exc), (exc.status, str(exc))

        # disabled status is preserved and the cert pair stays unchanged
        RB_STATE["nodes"][1]["status"] = "disabled"
        disabled_node = await client.update_node(1, name="rb1-disabled", port=62070)
        assert disabled_node.id == 1 and disabled_node.name == "rb1-disabled", disabled_node
        assert disabled_node.status == "disabled", disabled_node
        assert disabled_node.service_port == 62070, disabled_node
        assert RB_STATE["created_certs"][1] == (CERT, rb_key.strip())
    finally:
        for created_id in created_rb_ids:
            RB_STATE["created_certs"].pop(created_id, None)
        RB_STATE["nodes"] = saved_rb_nodes
        RB_STATE["polls"] = saved_rb_polls
        RB_STATE["created_certs"] = saved_rb_certs
        RB_STATE["next_id"] = saved_rb_next
        RB_STATE["force_401_once"] = False
        RB_STATE["denied"] = False

    print("REBECCA_CLIENT_OK")


asyncio.run(run_rebecca_client_tests())

# --------------------------------------------------------------------------- #
# 4. bot-level helpers (no Telegram network)
# --------------------------------------------------------------------------- #
os.environ.setdefault("BOT_TOKEN", "")
os.environ.setdefault("ADMIN_ID", "")
import bot as botmod  # noqa: E402
from ssh_runner import InstallResult, RebeccaResult  # noqa: E402

botmod.store = st
st.set_setting("panel_url", BASE)
st.set_setting("panel_username", "admin")
st.set_setting("panel_password", "s3cret")
st.set_setting("panel_core_id", 2)
assert st.panel_configured()
assert botmod._panel_client().base_url == BASE

# settings keyboard exposes the unified panel entry, logs, and no default-port controls
kb_data = [b.callback_data for row in botmod.settings_kb().inline_keyboard for b in row]
assert "panels:menu" in kb_data and "menu:logs" in kb_data, kb_data
assert "set:restore" in kb_data, kb_data
assert any(
    b.callback_data == "set:restore" and "ری استور" in b.text
    for row in botmod.settings_kb().inline_keyboard for b in row
)
assert "ری استور" in botmod.settings_text()
assert "panel:menu" not in kb_data and "rbpanel:menu" not in kb_data, kb_data
assert "set:service_port" not in kb_data and "set:api_port" not in kb_data, kb_data
assert not hasattr(botmod, "cb_set_service_port") and not hasattr(botmod, "cb_set_api_port")
assert not hasattr(botmod, "SettingsFlow")
panel_btns = [b.callback_data for row in botmod.panel_kb().inline_keyboard for b in row]
assert "panel:test" in panel_btns and "menu:main" in panel_btns and "menu:settings" in panel_btns
assert "panel:cores" not in panel_btns
assert not any(cb.startswith("panel:core") for cb in panel_btns), panel_btns

# main menu: one add-node button (asks which type), one panels button, logs moved to Settings
main_owner = botmod.main_menu_kb(True)
owner_cbs = [b.callback_data for row in main_owner.inline_keyboard for b in row]
assert "panels:menu" in owner_cbs and "nodes:new" in owner_cbs, owner_cbs
assert "panel:menu" not in owner_cbs and "rbpanel:menu" not in owner_cbs, owner_cbs
assert "pg:new" not in owner_cbs and "rb:new" not in owner_cbs, owner_cbs
assert "menu:logs" not in owner_cbs, owner_cbs
assert any(
    b.callback_data == "panels:menu" and b.text == "🌐 پنل‌ها"
    for row in main_owner.inline_keyboard for b in row
)
main_plain = botmod.main_menu_kb(False)
plain_cbs = [b.callback_data for row in main_plain.inline_keyboard for b in row]
assert "nodes:new" in plain_cbs and "panels:menu" not in plain_cbs, plain_cbs
assert "menu:logs" not in plain_cbs, plain_cbs

# summary text (core ids are never shown, even if legacy panel_core_id is set)
txt = botmod.panel_summary_text()
assert BASE in txt and "admin" in txt, txt
assert "Core" not in txt and "#2" not in txt, txt
st2 = Store(tempfile.mkdtemp(prefix="pgpanel2-"), 1)
botmod.store = st2
assert "هنوز پنلی تنظیم نشده" in botmod.panel_summary_text()
assert any(
    b.callback_data == "panels:menu"
    for row in botmod.main_menu_kb(True).inline_keyboard
    for b in row
)
assert "PasarGuard: <b>0</b> پنل (0 کامل)" in botmod.panels_home_text()

# followup keyboard only shows the panel button after an install in that chat
res = InstallResult(
    node_name="de1", host="1.2.3.4", ssh_port=22, service_port=62050, api_port=62051,
    api_key=str(uuid.uuid4()), cert_pem=CERT, cert_path="/var/lib/de1/certs/ssl_cert.pem",
    service_name="de1-service", service_state="active", container="pg-de1",
)
fb = [b.callback_data for row in botmod.followup_kb().inline_keyboard for b in row]
assert "pg:panel" not in fb, fb
fb = [b.callback_data for row in botmod.followup_kb(777).inline_keyboard for b in row]
assert "pg:panel" not in fb, fb
# pending install is persisted (survives restarts) and restored
botmod.store = st
botmod._remember_install(777, res)
assert st.last_installs()[777]["node_name"] == "de1"
botmod.LAST_INSTALL.clear()
botmod._restore_last_installs()
assert botmod.LAST_INSTALL[777].node_name == "de1"
assert botmod.LAST_INSTALL[777].cert_pem == CERT
botmod.LAST_INSTALL.clear()
st.pop_last_install(777)
assert st.last_installs() == {}
botmod.LAST_INSTALL[777] = res
fb = [b.callback_data for row in botmod.followup_kb(777).inline_keyboard for b in row]
assert fb == ["pg:panel", "menu:main"], fb
fb_other = [b.callback_data for row in botmod.followup_kb(888).inline_keyboard for b in row]
assert "pg:panel" not in fb_other
botmod.LAST_INSTALL.pop(777)

# preview text
botmod.store = st
preview = botmod._panel_preview_text(res)
for needle in ("de1", "1.2.3.4", "62050", "62051", "grpc", BASE, res.api_key):
    assert needle in preview, (needle, preview)
assert "Core" not in preview and "#2" not in preview, preview

# persisted on disk and reloaded by a fresh Store over the same data dir
assert Store(tmp, 123).panel_config() == {
    "url": BASE,
    "username": "admin",
    "password": "s3cret",
    "core_id": 2,
}

# ---- Rebecca panel helpers ----
RB_KEY = "-----BEGIN PRIVATE KEY-----\nRBTESTKEY\n-----END PRIVATE KEY-----\n"
rb_btns = [b.callback_data for row in botmod.rebecca_panel_kb().inline_keyboard for b in row]
assert "rbpanel:test" in rb_btns and "rbpanel:set:url" in rb_btns and "rbpanel:set:user" in rb_btns
assert "rbpanel:set:pass" in rb_btns and "rbpanel:clear" in rb_btns
assert "menu:main" in rb_btns and "menu:settings" in rb_btns
assert "rbpanel:cores" not in rb_btns and not any("core" in (cb or "") for cb in rb_btns), rb_btns

# unconfigured: unified panels entry in the main menu and settings, and a clear summary
assert not st.rebecca_panel_configured()
assert "هنوز پنل Rebecca تنظیم نشده" in botmod.rebecca_panel_summary_text()
owner_cbs = [
    b.callback_data
    for row in botmod.main_menu_kb(True).inline_keyboard
    for b in row
]
assert "panels:menu" in owner_cbs, owner_cbs
assert "rbpanel:menu" not in owner_cbs and "panel:menu" not in owner_cbs, owner_cbs
plain_rows = [b.callback_data for row in botmod.main_menu_kb(False).inline_keyboard for b in row]
assert "panels:menu" not in plain_rows, plain_rows
setting_cbs = [
    b.callback_data
    for row in botmod.settings_kb().inline_keyboard
    for b in row
]
assert "panels:menu" in setting_cbs and "menu:logs" in setting_cbs, setting_cbs
assert "rbpanel:menu" not in setting_cbs and "panel:menu" not in setting_cbs, setting_cbs
assert "Rebecca: <b>0</b> پنل (0 کامل)" in botmod.panels_home_text()

# configured: ✅ badge, summary shows endpoint + user and never the password
st.set_setting("rebecca_panel_url", BASE_RB + "/dashboard/")
st.set_setting("rebecca_panel_username", " admin ")
st.set_setting("rebecca_panel_password", "rb-secret")
assert st.rebecca_panel_configured()
rb_client = botmod._rebecca_panel_client()
assert rb_client.base_url == BASE_RB + "/dashboard" and rb_client.username == "admin"
rb_sum = botmod.rebecca_panel_summary_text()
assert BASE_RB + "/dashboard" in rb_sum and "admin" in rb_sum, rb_sum
assert "rb-secret" not in rb_sum and "Core" not in rb_sum, rb_sum
owner_cbs = [
    b.callback_data
    for row in botmod.main_menu_kb(True).inline_keyboard
    for b in row
]
assert "panels:menu" in owner_cbs, owner_cbs
setting_cbs = [
    b.callback_data
    for row in botmod.settings_kb().inline_keyboard
    for b in row
]
assert "panels:menu" in setting_cbs and "menu:logs" in setting_cbs, setting_cbs
assert "PasarGuard: <b>1</b> پنل (1 کامل)" in botmod.panels_home_text()
assert "Rebecca: <b>1</b> پنل (1 کامل)" in botmod.panels_home_text()

# pending Rebecca install: persisted under a separate key, restored, and offers rb:panel
rb_res = RebeccaResult(
    node_name="rbh1", host="10.0.0.5", ssh_port=22, service_port=62050, api_port=62051,
    channel="latest", version="v1.2.3", xray_version="25.1.1", cert_pem=CERT,
    cert_path="/var/lib/rbh1/cert.pem", service_name="rbh1.service",
    service_state="active", reinstalled=False, cert_key_pem=RB_KEY,
    cert_source="manual",
)
fb = [b.callback_data for row in botmod.followup_kb(777).inline_keyboard for b in row]
assert "rb:panel" not in fb, fb
botmod._remember_rebecca_install(777, rb_res)
assert 777 in botmod.LAST_REBECCA and st.last_installs("rebecca")[777]["node_name"] == "rbh1"
assert 777 not in st.last_installs()
assert st.last_installs("rebecca")[777]["cert_key_pem"] == RB_KEY
assert st.last_installs("rebecca")[777]["cert_source"] == "manual"
assert st.last_installs("rebecca")[777]["cert_token"] == ""
fb = [b.callback_data for row in botmod.followup_kb(777).inline_keyboard for b in row]
assert "rb:panel" in fb, fb
fb_none = [b.callback_data for row in botmod.followup_kb().inline_keyboard for b in row]
assert "rb:panel" not in fb_none, fb_none
fb_other = [b.callback_data for row in botmod.followup_kb(888).inline_keyboard for b in row]
assert "rb:panel" not in fb_other, fb_other

# both kinds can coexist for the same chat and survive a restart
botmod._remember_install(777, res)
fb_both = [b.callback_data for row in botmod.followup_kb(777).inline_keyboard for b in row]
assert "rb:panel" in fb_both and "pg:panel" in fb_both, fb_both
botmod.LAST_INSTALL.clear()
botmod.LAST_REBECCA.clear()
botmod._restore_last_installs()
assert botmod.LAST_INSTALL[777].node_name == "de1"
assert botmod.LAST_REBECCA[777].node_name == "rbh1"
assert botmod.LAST_REBECCA[777].cert_key_pem == RB_KEY
assert botmod.LAST_REBECCA[777].cert_source == "manual"
assert botmod.LAST_REBECCA[777].cert_token == ""
assert botmod.LAST_REBECCA[777].cert_pem == CERT
assert botmod.LAST_REBECCA[777].channel == "latest"
assert botmod.LAST_REBECCA[777].service_port == 62050 and botmod.LAST_REBECCA[777].api_port == 62051
fb = [b.callback_data for row in botmod.followup_kb(777).inline_keyboard for b in row]
assert "rb:panel" in fb and "pg:panel" in fb, fb
raw_pending = json.load(open(os.path.join(tmp, "last_install.json"), encoding="utf-8"))
assert "777" in raw_pending and "777:rebecca" in raw_pending, raw_pending.keys()
assert (os.stat(os.path.join(tmp, "last_install.json")).st_mode & 0o777) == 0o600
assert (os.stat(os.path.join(tmp, "settings.json")).st_mode & 0o777) == 0o600

# popping one kind leaves the other untouched
botmod.LAST_INSTALL.pop(777)
st.pop_last_install(777)
assert 777 in st.last_installs("rebecca") and 777 not in st.last_installs()
fb = [b.callback_data for row in botmod.followup_kb(777).inline_keyboard for b in row]
assert "rb:panel" in fb and "pg:panel" not in fb, fb
botmod.LAST_REBECCA.pop(777)
st.pop_last_install(777, kind="rebecca")
assert st.last_installs("rebecca") == {} and st.last_installs() == {}

# panel-issued certificate token/source persist across restart and preview shows source
rb_panel_res = RebeccaResult(
    node_name="rbh3", host="10.0.0.7", ssh_port=22, service_port=62050, api_port=62051,
    channel="latest", version="v1.2.3", xray_version="25.1.1", cert_pem=CERT,
    cert_path="/var/lib/rbh3/cert.pem", service_name="rbh3.service",
    service_state="active", reinstalled=False, cert_key_pem=RB_KEY,
    cert_token="pnd-tok-9", cert_source="panel",
)
botmod._remember_rebecca_install(778, rb_panel_res)
saved_panel = st.last_installs("rebecca")[778]
assert saved_panel["cert_token"] == "pnd-tok-9" and saved_panel["cert_source"] == "panel", saved_panel
botmod.LAST_REBECCA.clear()
botmod._restore_last_installs()
assert botmod.LAST_REBECCA[778].cert_token == "pnd-tok-9"
assert botmod.LAST_REBECCA[778].cert_source == "panel"
rb_preview_panel = botmod._rebecca_panel_preview_text(botmod.LAST_REBECCA[778])
assert "دریافت‌شده از پنل Rebecca" in rb_preview_panel, rb_preview_panel
assert "توکن گواهی پنل" in rb_preview_panel, rb_preview_panel
assert "pnd-tok-9" not in rb_preview_panel and "RBTESTKEY" not in rb_preview_panel, rb_preview_panel
botmod.LAST_REBECCA.pop(778)
st.pop_last_install(778, kind="rebecca")
assert st.last_installs("rebecca") == {}

# Rebecca preview text: shows metadata + cert fingerprint, never the private key
rb_preview = botmod._rebecca_panel_preview_text(rb_res)
for needle in (
    "rbh1", "10.0.0.5", "62050", "62051", BASE_RB + "/dashboard", "admin",
    "test-node", "Cert SHA-256", "آماده", "وارد کردن دستی bundle",
):
    assert needle in rb_preview, (needle, rb_preview)
assert "PRIVATE KEY" not in rb_preview and "RBTESTKEY" not in rb_preview, rb_preview
assert "rb-secret" not in rb_preview, rb_preview
cert_cn, cert_fp = botmod.rebecca_cert_summary(CERT)
assert cert_cn == "test-node" and len(cert_fp.split(":")) == 32, (cert_cn, cert_fp)
rb_preview_nokey = botmod._rebecca_panel_preview_text(
    RebeccaResult(
        node_name="rbh2", host="10.0.0.6", ssh_port=22, service_port=62050, api_port=62051,
        channel="latest", version="v1.2.3", xray_version="25.1.1", cert_pem=CERT,
        cert_path="/var/lib/rbh2/cert.pem", service_name="rbh2.service",
        service_state="active", reinstalled=False, cert_key_pem="",
    )
)
assert "موجود نیست" in rb_preview_nokey and "ثبت خودکار ممکن نیست" in rb_preview_nokey, rb_preview_nokey
rb_preview_tokonly = botmod._rebecca_panel_preview_text(
    RebeccaResult(
        node_name="rbh4", host="10.0.0.8", ssh_port=22, service_port=62050, api_port=62051,
        channel="latest", version="v1.2.3", xray_version="25.1.1", cert_pem=CERT,
        cert_path="/var/lib/rbh4/cert.pem", service_name="rbh4.service",
        service_state="active", reinstalled=False, cert_key_pem="",
        cert_token="pnd-only", cert_source="panel",
    )
)
assert "ثبت با توکن" in rb_preview_tokonly and "ثبت خودکار ممکن نیست" not in rb_preview_tokonly, rb_preview_tokonly
assert "pnd-only" not in rb_preview_tokonly, rb_preview_tokonly

# RebeccaRunner refuses to install without an explicit certificate bundle
from ssh_runner import RebeccaError, RebeccaRunner, RebeccaTarget  # noqa: E402


async def run_bundle_required_tests():
    runner = RebeccaRunner(RebeccaTarget(node_name="rbempty", host="198.51.100.7"))
    try:
        await runner.run()
        raise AssertionError("empty bundle should fail")
    except RebeccaError as exc:
        assert "bundle" in str(exc), str(exc)
    valid_bundle = f"{CERT}\n{RB_PENDING_KEY}\n"
    assert botmod.rebecca_bundle_error(valid_bundle.strip()) == "", botmod.rebecca_bundle_error(valid_bundle.strip())
    with_bundle = RebeccaRunner(
        RebeccaTarget(node_name="rbtest", host="198.51.100.7"),
        bundle=valid_bundle,
        cert_token="pnd-tok",
        cert_source="panel",
    )
    assert with_bundle._bundle and with_bundle._cert_token == "pnd-tok"
    assert with_bundle._cert_source == "panel"
    print("RB_BUNDLE_REQUIRED_OK")


asyncio.run(run_bundle_required_tests())
print("BOT_OK")

# --------------------------------------------------------------------------- #
# 5. handler-level simulation (fake Telegram update objects)
# --------------------------------------------------------------------------- #
from types import SimpleNamespace  # noqa: E402

botmod.OWNER_ID = 900000001
st.set_setting("panel_url", BASE)
st.set_setting("panel_username", "admin")
st.set_setting("panel_password", "s3cret")
st.set_setting("panel_core_id", 0)


class FakeMsg:
    def __init__(self, chat_id=777):
        self.chat = SimpleNamespace(id=chat_id)
        self.from_user = SimpleNamespace(id=chat_id)
        self.sent = []
        self.edits = []
        self.deleted = False

    async def answer(self, text, reply_markup=None, **kw):
        msg = FakeMsg(self.chat.id)
        msg.initial = text
        msg.reply_markup = reply_markup
        self.sent.append(msg)
        return msg

    async def edit_text(self, text, reply_markup=None, **kw):
        self.edits.append((text, reply_markup))
        return self

    async def delete(self):
        self.deleted = True


class FakeCall:
    def __init__(self, data, user_id, chat_id=None):
        self.data = data
        self.from_user = SimpleNamespace(id=user_id)
        self.message = FakeMsg(user_id if chat_id is None else chat_id)
        self.answers = 0

    async def answer(self, *a, **k):
        self.answers += 1


class FakeState:
    def __init__(self):
        self.data = {}
        self.state = None

    async def clear(self):
        self.data.clear()
        self.state = None

    async def get_state(self):
        return self.state

    async def get_data(self):
        return dict(self.data)

    async def update_data(self, data=None, **kw):
        if data:
            self.data.update(data)
        self.data.update(kw)
        return self.data

    async def set_state(self, s):
        self.state = s


def kb_callbacks(markup):
    if markup is None:
        return []
    return [b.callback_data for row in markup.inline_keyboard for b in row]


OWNER = botmod.OWNER_ID
ADMIN = 555


async def run_bot_handler_tests():
    global BASE
    # server still running; reset core selection to automatic
    st.set_setting("panel_core_id", 0)
    res2 = InstallResult(
        node_name="fr2", host="5.6.7.8", ssh_port=22, service_port=62050, api_port=62051,
        api_key=str(uuid.uuid4()), cert_pem=CERT,
        cert_path="/var/lib/fr2/certs/ssl_cert.pem",
        service_name="fr2-service", service_state="active", container="pg-fr2",
    )

    # --- pg:panel with nothing installed ---
    call = FakeCall("pg:panel", OWNER)
    await botmod.cb_pg_panel(call, FakeState())
    assert call.message.sent and "نودی برای ثبت" in call.message.sent[0].initial

    # --- pg:panel with install but panel not configured (owner) ---
    botmod.LAST_INSTALL[OWNER] = res2
    saved = st.panel_config()
    st.clear_panel()
    call = FakeCall("pg:panel", OWNER)
    await botmod.cb_pg_panel(call, FakeState())
    msg = call.message.sent[-1]
    assert "تنظیم نشده" in msg.initial, msg.initial
    assert "panel:menu" in kb_callbacks(msg.reply_markup)
    # non-owner gets told to ask the owner
    botmod.LAST_INSTALL[ADMIN] = res2
    call = FakeCall("pg:panel", ADMIN)
    await botmod.cb_pg_panel(call, FakeState())
    assert "مالک ربات" in call.message.sent[-1].initial
    botmod.LAST_INSTALL.pop(ADMIN, None)

    # --- configured: preview + confirm callback ---
    st.set_setting("panel_url", BASE)
    st.set_setting("panel_username", "admin")
    st.set_setting("panel_password", "s3cret")
    call = FakeCall("pg:panel", OWNER)
    await botmod.cb_pg_panel(call, FakeState())
    msg = call.message.sent[-1]
    assert "fr2" in msg.initial and "5.6.7.8" in msg.initial, msg.initial
    assert "pg:panel:go" in kb_callbacks(msg.reply_markup), kb_callbacks(msg.reply_markup)

    # --- settings menu: only the owner may open it ---
    call = FakeCall("panel:menu", ADMIN)
    await botmod.cb_panel_menu(call, FakeState())
    assert "فقط مالک" in call.message.sent[-1].initial
    call = FakeCall("panel:menu", OWNER, chat_id=OWNER)
    await botmod.cb_panel_menu(call, FakeState())
    assert BASE in call.message.edits[-1][0]
    assert "panel:test" in kb_callbacks(call.message.edits[-1][1])

    # --- set URL: rejects junk, accepts and normalises ---
    state = FakeState()
    state.state = botmod.PanelFlow.waiting_url
    bad = FakeMsg(OWNER)
    bad.text = "ftp://nope"
    await botmod.step_panel_url(bad, state)
    assert bad.sent and "⚠️" in bad.sent[-1].initial
    ok = FakeMsg(OWNER)
    ok.text = "panel.example.com:8000/dashboard/"
    await botmod.step_panel_url(ok, state)
    assert st.panel_config()["url"] == "https://panel.example.com:8000/dashboard"
    # restore mock base
    st.set_setting("panel_url", BASE)

    # --- core UI is gone; legacy callbacks silently fall back to the panel menu ---
    call = FakeCall("panel:cores", OWNER)
    await botmod.cb_panel_cores(call, FakeState())
    assert call.answers == 1
    text, markup = call.message.edits[-1]
    cbs = kb_callbacks(markup)
    assert "panel:cores" not in cbs and not any(cb.startswith("panel:core:") for cb in cbs), cbs
    assert "Core" not in text, text
    call = FakeCall("panel:core:2", OWNER)
    await botmod.cb_panel_core_pick(call)
    assert call.answers == 1
    assert st.panel_config()["core_id"] == 0

    # --- confirm: registration succeeds without core selection, polls to connected ---
    creates_before = len(STATE["creates"])
    call = FakeCall("pg:panel:go", OWNER)
    await botmod.cb_pg_panel_go(call, FakeState())
    assert OWNER not in botmod.LAST_INSTALL
    assert OWNER not in st.last_installs()
    assert len(STATE["creates"]) == creates_before + 1
    sent_payload = STATE["creates"][-1]
    assert sent_payload["name"] == "fr2" and sent_payload["core_config_id"] == 1
    assert STATE["create_paths"][-1] == "/api/node"
    assert sent_payload["address"] == "5.6.7.8" and sent_payload["server_ca"] == CERT
    status = call.message.sent[-1]
    final_text, final_kb = status.edits[-1]
    assert "نود در پنل ثبت شد" in final_text and "connected" in final_text, final_text
    assert "Node ID      : 2" in final_text
    assert "Core" not in final_text, final_text
    assert "pg:panel" not in kb_callbacks(final_kb)

    # --- duplicate registration -> 409 error, retry button, LAST_INSTALL kept ---
    botmod.LAST_INSTALL[OWNER] = res2
    call = FakeCall("pg:panel:go", OWNER)
    await botmod.cb_pg_panel_go(call, FakeState())
    assert OWNER in botmod.LAST_INSTALL
    text, markup = call.message.sent[-1].edits[-1]
    assert "از قبل در پنل وجود دارد" in text, text
    assert "pg:panel:go" in kb_callbacks(markup)
    botmod.LAST_INSTALL.pop(OWNER, None)

    # --- history records both attempts ---
    hist = store_hist = [h for h in st.history(20) if h.get("action") == "panel-register"]
    assert any(h["status"] == "ok" and h.get("panel_node_id") == 2 for h in hist), hist
    assert any(h["status"] == "failed" for h in hist), hist

    # --- panel:test against the mock with a saved /dashboard URL ---
    st.set_setting("panel_url", BASE + "/dashboard")
    call = FakeCall("panel:test", OWNER)
    await botmod.cb_panel_test(call)
    text = call.message.sent[-1].edits[-1][0]
    assert "اتصال موفق" in text and BASE + "/dashboard" in text, text
    assert "Core" not in text and "Default" not in text, text
    st.set_setting("panel_url", BASE)

    # --- registration with a bad credential surfaces a clean error ---
    st.set_setting("panel_password", "wrong")
    botmod.LAST_INSTALL[OWNER] = res2
    call = FakeCall("pg:panel:go", OWNER)
    await botmod.cb_pg_panel_go(call, FakeState())
    text, _ = call.message.sent[-1].edits[-1]
    assert "ثبت در پنل ناموفق" in text and "Incorrect username or password" in text, text
    assert OWNER in botmod.LAST_INSTALL
    st.set_setting("panel_password", "s3cret")

    # --- restricted admin: cores endpoint 403, registration still succeeds silently ---
    STATE["cores_denied"] = True
    try:
        call = FakeCall("panel:test", OWNER)
        await botmod.cb_panel_test(call)
        text = call.message.sent[-1].edits[-1][0]
        assert "اتصال موفق" in text and "Core" not in text and "در دسترس نیست" not in text, text

        res3 = InstallResult(
            node_name="fr3", host="9.9.9.9", ssh_port=22, service_port=62050, api_port=62051,
            api_key=str(uuid.uuid4()), cert_pem=CERT,
            cert_path="/var/lib/fr3/certs/ssl_cert.pem",
            service_name="fr3-service", service_state="active", container="pg-fr3",
        )
        st.set_setting("panel_core_id", 0)
        botmod.LAST_INSTALL[OWNER] = res3
        call = FakeCall("pg:panel:go", OWNER)
        await botmod.cb_pg_panel_go(call, FakeState())
        assert OWNER not in botmod.LAST_INSTALL
        payload = STATE["creates"][-1]
        assert payload["name"] == "fr3" and payload["core_config_id"] == 1, payload
        assert STATE["create_paths"][-1] == "/api/node"
        text = call.message.sent[-1].edits[-1][0]
        assert "نود در پنل ثبت شد" in text, text
        assert "Core" not in text and "core" not in text, text
        hist3 = [
            h for h in st.history(30)
            if h.get("action") == "panel-register" and h.get("node_name") == "fr3"
        ]
        assert any(h.get("status") == "ok" for h in hist3), hist3
    finally:
        STATE["cores_denied"] = False
        st.set_setting("panel_core_id", 0)

    # --- panel summary mentions configured state ---
    assert "ذخیره شده" in botmod.panel_summary_text()
    print("HANDLERS_OK")


async def run_rebecca_bot_handler_tests():
    # clean slate for Rebecca while PasarGuard settings stay configured
    st.clear_rebecca_panel()
    st.set_setting("rebecca_panel_url", BASE_RB + "/dashboard/")
    st.set_setting("rebecca_panel_username", "admin")
    st.set_setting("rebecca_panel_password", "rb-secret")
    assert st.rebecca_panel_configured() and st.panel_configured()
    botmod.store = st
    botmod.LAST_REBECCA.clear()
    botmod.LAST_INSTALL.clear()

    def rb_result(name="rbh1", host="10.0.0.5", service_port=62050, api_port=62051,
                  key=True, token="", source=""):
        return RebeccaResult(
            node_name=name, host=host, ssh_port=22, service_port=service_port,
            api_port=api_port, channel="latest", version="v1.0.0",
            xray_version="25.1.1", cert_pem=CERT,
            cert_path=f"/var/lib/{name}/cert.pem", service_name=f"{name}.service",
            service_state="active", reinstalled=False,
            cert_key_pem=RB_KEY if key else "", cert_token=token,
            cert_source=source,
        )

    # --- settings menu: owner-only, shows configured endpoint + user, never the password ---
    call = FakeCall("rbpanel:menu", ADMIN)
    await botmod.cb_rbpanel_menu(call, FakeState())
    assert "فقط مالک" in call.message.sent[-1].initial
    state = FakeState()
    state.state = "something-else"
    call = FakeCall("rbpanel:menu", OWNER)
    await botmod.cb_rbpanel_menu(call, state)
    text, markup = call.message.edits[-1]
    assert BASE_RB + "/dashboard" in text and "admin" in text and "rb-secret" not in text, text
    cbs = kb_callbacks(markup)
    assert "rbpanel:test" in cbs and "rbpanel:clear" in cbs and "menu:main" in cbs, cbs
    assert "rbpanel:cores" not in cbs and not any("core" in (cb or "") for cb in cbs), cbs
    assert state.state is None

    # --- set URL: owner-only, rejects junk, normalises and saves ---
    call = FakeCall("rbpanel:set:url", ADMIN)
    state = FakeState()
    await botmod.cb_rbpanel_set_url(call, state)
    assert "فقط مالک" in call.message.sent[-1].initial and state.state is None
    call = FakeCall("rbpanel:set:url", OWNER)
    state = FakeState()
    await botmod.cb_rbpanel_set_url(call, state)
    assert state.state == botmod.RebeccaPanelFlow.waiting_url
    assert BASE_RB + "/dashboard" in call.message.sent[-1].initial
    bad = FakeMsg(OWNER)
    bad.text = "ftp://nope"
    await botmod.step_rbpanel_url(bad, state)
    assert "⚠️" in bad.sent[-1].initial
    assert st.rebecca_panel_config()["url"] == BASE_RB + "/dashboard/"
    assert not bad.deleted
    ok = FakeMsg(OWNER)
    ok.text = "  rb.panel.example:8443/dashboard/  "
    await botmod.step_rbpanel_url(ok, state)
    assert st.rebecca_panel_config()["url"] == "https://rb.panel.example:8443/dashboard"
    assert state.state is None
    assert "rb.panel.example:8443/dashboard" in ok.sent[-1].initial
    # non-owner message in the state is ignored
    stranger = FakeMsg(ADMIN)
    stranger.text = "https://evil.example.com"
    st_state = FakeState()
    st_state.state = botmod.RebeccaPanelFlow.waiting_url
    await botmod.step_rbpanel_url(stranger, st_state)
    assert st.rebecca_panel_config()["url"] == "https://rb.panel.example:8443/dashboard"
    assert st_state.state is None and not stranger.sent
    # restore the mock base
    st.set_setting("rebecca_panel_url", BASE_RB + "/dashboard/")

    # --- set username: owner-only, trimmed, rejects empty, non-owner ignored ---
    call = FakeCall("rbpanel:set:user", ADMIN)
    state = FakeState()
    await botmod.cb_rbpanel_set_user(call, state)
    assert "فقط مالک" in call.message.sent[-1].initial and state.state is None
    call = FakeCall("rbpanel:set:user", OWNER)
    state = FakeState()
    await botmod.cb_rbpanel_set_user(call, state)
    assert state.state == botmod.RebeccaPanelFlow.waiting_username
    assert "admin" in call.message.sent[-1].initial
    empty = FakeMsg(OWNER)
    empty.text = "   "
    await botmod.step_rbpanel_username(empty, state)
    assert "⚠️" in empty.sent[-1].initial
    assert st.rebecca_panel_config()["username"] == "admin"
    good = FakeMsg(OWNER)
    good.text = "  rbadmin  "
    await botmod.step_rbpanel_username(good, state)
    assert st.rebecca_panel_config()["username"] == "rbadmin"
    assert state.state is None
    assert "rbadmin" in good.sent[-1].initial
    stranger = FakeMsg(ADMIN)
    stranger.text = "hacker"
    st_state = FakeState()
    st_state.state = botmod.RebeccaPanelFlow.waiting_username
    await botmod.step_rbpanel_username(stranger, st_state)
    assert st.rebecca_panel_config()["username"] == "rbadmin"
    assert st_state.state is None and not stranger.sent
    st.set_setting("rebecca_panel_username", "admin")

    # --- set password: message deleted, stored verbatim, never echoed ---
    call = FakeCall("rbpanel:set:pass", ADMIN)
    state = FakeState()
    await botmod.cb_rbpanel_set_pass(call, state)
    assert "فقط مالک" in call.message.sent[-1].initial and state.state is None
    call = FakeCall("rbpanel:set:pass", OWNER)
    state = FakeState()
    await botmod.cb_rbpanel_set_pass(call, state)
    assert state.state == botmod.RebeccaPanelFlow.waiting_password
    empty = FakeMsg(OWNER)
    empty.text = "   "
    await botmod.step_rbpanel_password(empty, state)
    assert "⚠️" in empty.sent[-1].initial and not empty.deleted
    assert st.rebecca_panel_config()["password"] == "rb-secret"
    good = FakeMsg(OWNER)
    good.text = "  new rb secret  "
    await botmod.step_rbpanel_password(good, state)
    assert good.deleted
    assert state.state is None
    assert st.rebecca_panel_config()["password"] == "  new rb secret  "
    assert "new rb secret" not in good.sent[-1].initial
    assert "ذخیره شد" in good.sent[-1].initial
    stranger = FakeMsg(ADMIN)
    stranger.text = "evil-pass"
    st_state = FakeState()
    st_state.state = botmod.RebeccaPanelFlow.waiting_password
    await botmod.step_rbpanel_password(stranger, st_state)
    assert not stranger.deleted and not stranger.sent
    assert st.rebecca_panel_config()["password"] == "  new rb secret  "
    assert st_state.state is None
    st.set_setting("rebecca_panel_password", "rb-secret")

    # --- connection test: owner-only, incomplete config, wrong password, success ---
    call = FakeCall("rbpanel:test", ADMIN)
    await botmod.cb_rbpanel_test(call)
    assert "فقط مالک" in call.message.sent[-1].initial
    saved_cfg = st.rebecca_panel_config()
    st.clear_rebecca_panel()
    try:
        call = FakeCall("rbpanel:test", OWNER)
        await botmod.cb_rbpanel_test(call)
        assert "اول آدرس" in call.message.sent[-1].initial
        assert not call.message.sent[-1].edits
    finally:
        st.set_setting("rebecca_panel_url", saved_cfg["url"])
        st.set_setting("rebecca_panel_username", saved_cfg["username"])
        st.set_setting("rebecca_panel_password", saved_cfg["password"])
    assert st.rebecca_panel_configured()
    st.set_setting("rebecca_panel_password", "wrong")
    call = FakeCall("rbpanel:test", OWNER)
    await botmod.cb_rbpanel_test(call)
    text = call.message.sent[-1].edits[-1][0]
    assert "اتصال ناموفق" in text and "Incorrect username or password" in text, text
    st.set_setting("rebecca_panel_password", "rb-secret")
    call = FakeCall("rbpanel:test", OWNER)
    await botmod.cb_rbpanel_test(call)
    text, markup = call.message.sent[-1].edits[-1]
    assert "اتصال موفق" in text and BASE_RB + "/dashboard" in text and "admin" in text, text
    assert "rb-secret" not in text and "Core" not in text and "core" not in text, text
    assert "rbpanel:test" in kb_callbacks(markup)

    # --- rb:panel: preview / guard flows ---
    botmod.LAST_REBECCA.clear()
    call = FakeCall("rb:panel", OWNER)
    await botmod.cb_rb_panel(call, FakeState())
    assert "نودی برای ثبت در پنل Rebecca" in call.message.sent[-1].initial

    botmod.LAST_REBECCA[OWNER] = rb_result()
    st.clear_rebecca_panel()
    call = FakeCall("rb:panel", OWNER)
    await botmod.cb_rb_panel(call, FakeState())
    msg = call.message.sent[-1]
    assert "تنظیم نشده" in msg.initial, msg.initial
    assert "rbpanel:menu" in kb_callbacks(msg.reply_markup)
    botmod.LAST_REBECCA[ADMIN] = rb_result()
    call = FakeCall("rb:panel", ADMIN, chat_id=ADMIN)
    await botmod.cb_rb_panel(call, FakeState())
    assert "مالک ربات" in call.message.sent[-1].initial
    assert not call.message.sent[-1].reply_markup
    botmod.LAST_REBECCA.pop(ADMIN, None)

    st.set_setting("rebecca_panel_url", BASE_RB + "/dashboard/")
    st.set_setting("rebecca_panel_username", "admin")
    st.set_setting("rebecca_panel_password", "rb-secret")
    state = FakeState()
    state.state = "leftover"
    call = FakeCall("rb:panel", OWNER)
    await botmod.cb_rb_panel(call, state)
    msg = call.message.sent[-1]
    for needle in ("rbh1", "10.0.0.5", "62050", "62051", BASE_RB + "/dashboard", "admin", "test-node", "Cert SHA-256"):
        assert needle in msg.initial, (needle, msg.initial)
    assert "RBTESTKEY" not in msg.initial and "PRIVATE KEY" not in msg.initial, msg.initial
    assert "rb-secret" not in msg.initial, msg.initial
    cbs = kb_callbacks(msg.reply_markup)
    assert "rb:panel:go" in cbs and "rbpanel:menu" in cbs and "rbpanel:cancel" in cbs, cbs
    assert state.state is None

    # --- rb:panel:go success: posts cert+key, polls to connected, records history, clears pending ---
    st.save_last_install(999, {"node_name": "fr-keep", "saved_at": 9})
    botmod._remember_rebecca_install(OWNER, rb_result())
    assert OWNER in botmod.LAST_REBECCA and OWNER in st.last_installs("rebecca")
    new_id = RB_STATE["next_id"]
    RB_STATE["polls"][new_id] = 1  # first status poll already reports connected
    creates_before = len(RB_STATE["creates"])
    call = FakeCall("rb:panel:go", OWNER)
    await botmod.cb_rb_panel_go(call, FakeState())
    assert len(RB_STATE["creates"]) == creates_before + 1
    sent = RB_STATE["creates"][-1]
    assert sent["name"] == "rbh1" and sent["address"] == "10.0.0.5", sent
    assert sent["port"] == 62050 and sent["control_port"] == 62050, sent
    assert sent["api_port"] == 62051, sent
    assert sent["certificate"] == CERT and sent["certificate_key"] == RB_KEY.strip(), sent.keys()
    assert sent["usage_coefficient"] == 1.0 and sent["proxy_enabled"] is False, sent
    assert "core_config_id" not in sent and "core_id" not in sent, sent
    assert OWNER not in botmod.LAST_REBECCA
    assert OWNER not in st.last_installs("rebecca")
    assert st.last_installs()[999]["node_name"] == "fr-keep"
    assert 999 not in st.last_installs("rebecca")
    status = call.message.sent[-1]
    final_text, final_kb = status.edits[-1]
    assert "نود در پنل Rebecca ثبت شد" in final_text, final_text
    assert "connected" in final_text and "🟢" in final_text, final_text
    assert f"Node ID      : {new_id}" in final_text, final_text
    assert "Rebecca" in final_text
    assert "PRIVATE KEY" not in final_text and "RBTESTKEY" not in final_text, final_text
    assert "rb-secret" not in final_text, final_text
    assert "Core" not in final_text and "core" not in final_text, final_text
    final_cbs = kb_callbacks(final_kb)
    assert "rb:panel" not in final_cbs and "pg:panel" not in final_cbs, final_cbs
    assert final_cbs == ["menu:main"], final_cbs
    hist_ok = [
        h for h in st.history(50)
        if h.get("action") == "rebecca-panel-register" and h.get("status") == "ok"
    ]
    assert hist_ok and hist_ok[0]["panel_node_id"] == new_id, hist_ok
    assert hist_ok[0]["node_status"] == "connected", hist_ok[0]
    assert hist_ok[0]["node_name"] == "rbh1" and hist_ok[0]["host"] == "10.0.0.5", hist_ok[0]
    assert st.last_installs()[999]["node_name"] == "fr-keep"
    st.pop_last_install(999)

    # --- duplicate (409): friendly message, retry button, pending kept, failed history ---
    botmod._remember_rebecca_install(OWNER, rb_result())
    creates_before = len(RB_STATE["creates"])
    call = FakeCall("rb:panel:go", OWNER)
    await botmod.cb_rb_panel_go(call, FakeState())
    assert len(RB_STATE["creates"]) == creates_before + 1
    text, markup = call.message.sent[-1].edits[-1]
    assert "ثبت در پنل Rebecca ناموفق" in text, text
    assert "نودی با نام «rbh1» از قبل در پنل Rebecca وجود دارد" in text, text
    assert "already exists" in text, text
    assert "PRIVATE KEY" not in text and "rb-secret" not in text, text
    cbs = kb_callbacks(markup)
    assert "rb:panel:go" in cbs and "rbpanel:menu" in cbs, cbs
    assert OWNER in botmod.LAST_REBECCA and OWNER in st.last_installs("rebecca")
    hist_failed = [
        h for h in st.history(50)
        if h.get("action") == "rebecca-panel-register" and h.get("status") == "failed"
    ]
    assert hist_failed and "از قبل" in hist_failed[0]["error"], hist_failed

    # --- registration with wrong password: clean error, pending kept, retry possible ---
    st.set_setting("rebecca_panel_password", "wrong")
    creates_before = len(RB_STATE["creates"])
    call = FakeCall("rb:panel:go", OWNER)
    await botmod.cb_rb_panel_go(call, FakeState())
    assert len(RB_STATE["creates"]) == creates_before
    text, _ = call.message.sent[-1].edits[-1]
    assert "ثبت در پنل Rebecca ناموفق" in text, text
    assert "Incorrect username or password" in text, text
    assert OWNER in botmod.LAST_REBECCA and OWNER in st.last_installs("rebecca")
    st.set_setting("rebecca_panel_password", "rb-secret")

    # --- rb:panel:go with panel-issued token: sends certificate_token, consumes pending ---
    tok_name = "rbh-tok"
    botmod._remember_rebecca_install(
        OWNER, rb_result(name=tok_name, token="pnd-reg-1", source="panel")
    )
    RB_STATE["pending"]["pnd-reg-1"] = {
        "certificate": CERT,
        "certificate_key": RB_PENDING_KEY,
        "expires_at": time.time() + 600,
    }
    creates_before = len(RB_STATE["creates"])
    call = FakeCall("rb:panel:go", OWNER)
    await botmod.cb_rb_panel_go(call, FakeState())
    assert len(RB_STATE["creates"]) == creates_before + 1, RB_STATE["creates"][creates_before:]
    sent_tok = RB_STATE["creates"][-1]
    assert sent_tok["name"] == tok_name and sent_tok["certificate_token"] == "pnd-reg-1", sent_tok
    assert "certificate" not in sent_tok and "certificate_key" not in sent_tok, sent_tok
    assert "pnd-reg-1" not in RB_STATE["pending"]
    assert OWNER not in botmod.LAST_REBECCA and OWNER not in st.last_installs("rebecca")
    final_tok_text = call.message.sent[-1].edits[-1][0]
    assert "نود در پنل Rebecca ثبت شد" in final_tok_text and tok_name in final_tok_text, final_tok_text
    tok_node_id = RB_STATE["next_id"] - 1
    assert RB_STATE["created_certs"][tok_node_id] == (CERT, RB_PENDING_KEY), RB_STATE["created_certs"]

    # --- expired/invalid token falls back to node certificate + key ---
    fb_name = "rbh-fb"
    botmod._remember_rebecca_install(
        OWNER, rb_result(name=fb_name, token="pnd-expired", source="panel")
    )
    assert "pnd-expired" not in RB_STATE["pending"]
    creates_before = len(RB_STATE["creates"])
    call = FakeCall("rb:panel:go", OWNER)
    await botmod.cb_rb_panel_go(call, FakeState())
    assert len(RB_STATE["creates"]) == creates_before + 2, RB_STATE["creates"][creates_before:]
    first_sent, second_sent = RB_STATE["creates"][creates_before:]
    assert first_sent["certificate_token"] == "pnd-expired", first_sent
    assert "certificate" not in first_sent and "certificate_key" not in first_sent, first_sent
    assert "certificate_token" not in second_sent, second_sent
    assert second_sent["certificate"] == CERT and second_sent["certificate_key"] == RB_KEY.strip(), second_sent
    fb_text = call.message.sent[-1].edits[-1][0]
    assert "نود در پنل Rebecca ثبت شد" in fb_text and fb_name in fb_text, fb_text
    assert OWNER not in botmod.LAST_REBECCA and OWNER not in st.last_installs("rebecca")
    fb_node_id = RB_STATE["next_id"] - 1
    assert RB_STATE["created_certs"][fb_node_id] == (CERT, RB_KEY.strip()), RB_STATE["created_certs"]

    # --- missing private key / certificate: refused before any API call ---
    for missing in ("key", "cert"):
        if missing == "key":
            r = rb_result(name="rb-nokey", key=False)
        else:
            r = rb_result(name="rb-nocert")
            r.cert_pem = ""
        botmod.LAST_REBECCA[OWNER] = r
        creates_before = len(RB_STATE["creates"])
        call = FakeCall("rb:panel:go", OWNER)
        await botmod.cb_rb_panel_go(call, FakeState())
        assert len(RB_STATE["creates"]) == creates_before
        assert "گواهی یا کلید خصوصی" in call.message.sent[-1].initial
        assert OWNER in botmod.LAST_REBECCA
    botmod.LAST_REBECCA.pop(OWNER, None)

    # --- unconfigured / missing pending / busy lock guards ---
    botmod.LAST_REBECCA.clear()
    call = FakeCall("rb:panel:go", OWNER)
    await botmod.cb_rb_panel_go(call, FakeState())
    assert "نودی برای ثبت در پنل Rebecca" in call.message.sent[-1].initial
    botmod.LAST_REBECCA[OWNER] = rb_result(name="rb-guard")
    st.clear_rebecca_panel()
    creates_before = len(RB_STATE["creates"])
    call = FakeCall("rb:panel:go", OWNER)
    await botmod.cb_rb_panel_go(call, FakeState())
    assert len(RB_STATE["creates"]) == creates_before
    assert "تنظیمات پنل Rebecca کامل نیست" in call.message.sent[-1].initial
    assert OWNER in botmod.LAST_REBECCA
    st.set_setting("rebecca_panel_url", BASE_RB + "/dashboard/")
    st.set_setting("rebecca_panel_username", "admin")
    st.set_setting("rebecca_panel_password", "rb-secret")
    async with botmod.install_lock:
        call = FakeCall("rb:panel:go", OWNER)
        await botmod.cb_rb_panel_go(call, FakeState())
    assert len(RB_STATE["creates"]) == creates_before
    assert "یک عملیات دیگر" in call.message.sent[-1].initial
    assert OWNER in botmod.LAST_REBECCA
    botmod.LAST_REBECCA.pop(OWNER, None)
    st.pop_last_install(OWNER, kind="rebecca")

    # --- clear confirmation: owner-only, only Rebecca settings are cleared ---
    st.set_setting("rebecca_panel_url", BASE_RB + "/dashboard/")
    st.set_setting("rebecca_panel_username", "admin")
    st.set_setting("rebecca_panel_password", "rb-secret")
    call = FakeCall("rbpanel:clear", ADMIN)
    await botmod.cb_rbpanel_clear(call)
    assert not call.message.edits and st.rebecca_panel_configured()
    call = FakeCall("rbpanel:clear", OWNER)
    await botmod.cb_rbpanel_clear(call)
    text, markup = call.message.edits[-1]
    assert "مطمئنید" in text and "rbpanel:clear:yes" in kb_callbacks(markup)
    assert st.rebecca_panel_configured()
    call = FakeCall("rbpanel:clear:yes", ADMIN)
    await botmod.cb_rbpanel_clear_yes(call)
    assert not call.message.edits and st.rebecca_panel_configured()
    call = FakeCall("rbpanel:clear:yes", OWNER)
    await botmod.cb_rbpanel_clear_yes(call)
    assert not st.rebecca_panel_configured()
    assert st.rebecca_panel_config() == {"url": "", "username": "", "password": ""}
    assert "تنظیم نشده" in call.message.edits[-1][0]
    # PasarGuard settings survive untouched
    pg_cfg = st.panel_config()
    assert pg_cfg["url"] == BASE and pg_cfg["username"] == "admin" and pg_cfg["password"] == "s3cret"
    cbs = kb_callbacks(call.message.edits[-1][1])
    assert "rbpanel:set:url" in cbs and "menu:main" in cbs
    settings_after = [(b.text, b.callback_data) for row in botmod.settings_kb().inline_keyboard for b in row]
    setting_cbs_after = [cb for _text, cb in settings_after]
    assert "panels:menu" in setting_cbs_after, settings_after
    assert "rbpanel:menu" not in setting_cbs_after and "panel:menu" not in setting_cbs_after, settings_after

    call = FakeCall("rbpanel:cancel", OWNER)
    await botmod.cb_rbpanel_cancel(call)
    assert call.message.deleted and call.answers == 1

    # --- install flow: after API port, choose manual bundle or fetch cert from panel ---
    calls = []

    async def fake_start(anchor, st_):
        calls.append((anchor, await st_.get_data()))

    botmod._RB_CERT_FETCHING.clear()

    def rb_flow_state(api_port=62051):
        state = FakeState()
        state.data.update({
            "node_name": "rbflow", "channel": "latest", "host": "10.0.0.9",
            "ssh_port": 22, "password": "pw", "service_port": 62050,
            "api_port": api_port,
        })
        return state

    orig_start = botmod._start_rebecca_install
    botmod._start_rebecca_install = fake_start
    try:
        st.clear_rebecca_panel()
        state = FakeState()
        state.data.update({"service_port": 62050})
        state.state = botmod.RebeccaFlow.rb_api_port
        same = FakeMsg(OWNER)
        same.text = "62050"
        await botmod.step_rb_api_port(same, state)
        assert "یکی" in same.sent[-1].initial and not calls
        assert state.state == botmod.RebeccaFlow.rb_api_port
        msg = FakeMsg(OWNER)
        msg.text = "62051"
        await botmod.step_rb_api_port(msg, state)
        assert state.state == botmod.RebeccaFlow.rb_cert
        assert not calls
        assert state.data["api_port"] == 62051 and state.data["service_port"] == 62050
        assert state.data["bundle"] == "" and state.data["cert_source"] == ""
        choice_text = msg.sent[-1].initial
        assert "روش گواهی SSL" in choice_text, choice_text
        assert "وارد کردن دستی bundle" in choice_text, choice_text
        assert "دریافت گواهی از پنل Rebecca" in choice_text, choice_text
        choice_cbs = kb_callbacks(msg.sent[-1].reply_markup)
        assert "rb:cert:manual" in choice_cbs and "rb:cert:panel" in choice_cbs, choice_cbs
        assert "flow:cancel" in choice_cbs, choice_cbs

        # panel option while unconfigured: owner is pointed to settings, state stays on choice
        unconf_state = rb_flow_state()
        unconf_state.state = botmod.RebeccaFlow.rb_cert
        cert_creates_before = RB_STATE["cert_new_creates"]
        call = FakeCall("rb:cert:panel", OWNER)
        await botmod.cb_rb_cert_panel(call, unconf_state)
        assert RB_STATE["cert_new_creates"] == cert_creates_before and not calls
        unconf_text, unconf_kb = call.message.edits[-1]
        assert "تنظیم نشده" in unconf_text, unconf_text
        unconf_cbs = kb_callbacks(unconf_kb)
        assert "rb:cert:manual" in unconf_cbs and "rbpanel:menu" in unconf_cbs, unconf_cbs
        assert "flow:cancel" in unconf_cbs, unconf_cbs
        assert unconf_state.state == botmod.RebeccaFlow.rb_cert
        # non-owner is told to ask the owner and gets no settings button
        nonowner_state = rb_flow_state()
        nonowner_state.state = botmod.RebeccaFlow.rb_cert
        call = FakeCall("rb:cert:panel", ADMIN)
        await botmod.cb_rb_cert_panel(call, nonowner_state)
        nonowner_text, nonowner_kb = call.message.edits[-1]
        assert "مالک ربات" in nonowner_text, nonowner_text
        assert "rbpanel:menu" not in kb_callbacks(nonowner_kb), kb_callbacks(nonowner_kb)
        assert "rb:cert:manual" in kb_callbacks(nonowner_kb)

        # manual method: switch to bundle prompt and mark source manual
        manual_state = rb_flow_state()
        manual_state.state = botmod.RebeccaFlow.rb_cert
        call = FakeCall("rb:cert:manual", OWNER)
        await botmod.cb_rb_cert_manual(call, manual_state)
        assert manual_state.state == botmod.RebeccaFlow.rb_bundle
        assert manual_state.data["cert_source"] == "manual"
        assert manual_state.data["cert_token"] == "" and manual_state.data["bundle"] == ""
        manual_text, manual_kb = call.message.edits[-1]
        assert "bundle" in manual_text and "دستی" in manual_text, manual_text
        manual_cbs = kb_callbacks(manual_kb)
        assert "rb:cert:panel" in manual_cbs and "flow:cancel" in manual_cbs, manual_cbs
        # invalid manual bundle is rejected and never starts an install
        bad_bundle_msg = FakeMsg(OWNER)
        bad_bundle_msg.text = "not a bundle"
        calls_before = len(calls)
        await botmod.step_rb_bundle(bad_bundle_msg, manual_state)
        assert "CERTIFICATE" in bad_bundle_msg.sent[-1].initial
        assert len(calls) == calls_before
        assert manual_state.state == botmod.RebeccaFlow.rb_bundle
        # valid manual bundle starts install with empty token and manual source
        valid_bundle = f"{CERT}\n{RB_PENDING_KEY}\n"
        good_bundle_msg = FakeMsg(OWNER)
        good_bundle_msg.text = valid_bundle
        await botmod.step_rb_bundle(good_bundle_msg, manual_state)
        assert len(calls) == calls_before + 1, calls
        manual_data = calls[-1][1]
        assert manual_data["bundle"].strip() == valid_bundle.strip(), manual_data
        assert manual_data["cert_source"] == "manual" and manual_data["cert_token"] == "", manual_data

        # panel option when configured: fetch cert/key/token, then start install
        st.set_setting("rebecca_panel_url", BASE_RB + "/dashboard/")
        st.set_setting("rebecca_panel_username", "admin")
        st.set_setting("rebecca_panel_password", "rb-secret")
        assert st.rebecca_panel_configured()
        panel_state = rb_flow_state(api_port=62052)
        panel_state.state = botmod.RebeccaFlow.rb_cert
        cert_creates_before = RB_STATE["cert_new_creates"]
        calls_before = len(calls)
        call = FakeCall("rb:cert:panel", OWNER)
        await botmod.cb_rb_cert_panel(call, panel_state)
        assert RB_STATE["cert_new_creates"] == cert_creates_before + 1
        assert len(calls) == calls_before + 1, calls
        panel_data = calls[-1][1]
        assert panel_data["api_port"] == 62052 and panel_data["service_port"] == 62050, panel_data
        assert panel_data["cert_source"] == "panel", panel_data
        assert panel_data["cert_token"].startswith("pnd-"), panel_data
        assert panel_data["cert_token"] in RB_STATE["pending"]
        assert panel_data["bundle"].strip() == valid_bundle.strip(), panel_data["bundle"]
        assert botmod.rebecca_bundle_error(panel_data["bundle"].strip()) == ""
        assert "در حال دریافت" in call.message.edits[0][0], call.message.edits
        assert "دریافت شد" in call.message.edits[-1][0], call.message.edits
        assert OWNER not in botmod._RB_CERT_FETCHING

        # panel option from the manual prompt also fetches the certificate
        switch_state = rb_flow_state(api_port=62054)
        switch_state.state = botmod.RebeccaFlow.rb_bundle
        calls_before = len(calls)
        call = FakeCall("rb:cert:panel", OWNER)
        await botmod.cb_rb_cert_panel(call, switch_state)
        assert len(calls) == calls_before + 1
        assert calls[-1][1]["cert_source"] == "panel"
        assert calls[-1][1]["api_port"] == 62054

        # panel failure: readable error, retry/manual buttons, data cleared, retry works
        RB_STATE["cert_new_fail"] = True
        fail_state = rb_flow_state(api_port=62053)
        fail_state.state = botmod.RebeccaFlow.rb_cert
        calls_before = len(calls)
        cert_creates_before = RB_STATE["cert_new_creates"]
        call = FakeCall("rb:cert:panel", OWNER)
        await botmod.cb_rb_cert_panel(call, fail_state)
        assert RB_STATE["cert_new_creates"] == cert_creates_before
        fail_text, fail_kb = call.message.edits[-1]
        assert "ناموفق" in fail_text and "internal server error" in fail_text, fail_text
        fail_cbs = kb_callbacks(fail_kb)
        assert "rb:cert:panel" in fail_cbs and "rb:cert:manual" in fail_cbs, fail_cbs
        assert "flow:cancel" in fail_cbs, fail_cbs
        assert len(calls) == calls_before
        assert fail_state.state == botmod.RebeccaFlow.rb_cert
        assert fail_state.data["bundle"] == "" and fail_state.data["cert_token"] == ""
        assert fail_state.data["api_port"] == 62053
        assert OWNER not in botmod._RB_CERT_FETCHING
        RB_STATE["cert_new_fail"] = False
        call = FakeCall("rb:cert:panel", OWNER)
        await botmod.cb_rb_cert_panel(call, fail_state)
        assert len(calls) == calls_before + 1
        assert calls[-1][1]["cert_source"] == "panel"
        assert calls[-1][1]["api_port"] == 62053

        # stale callback / missing flow data is rejected cleanly
        stale_state = FakeState()
        stale_state.state = botmod.RebeccaFlow.rb_cert
        call = FakeCall("rb:cert:panel", OWNER)
        await botmod.cb_rb_cert_panel(call, stale_state)
        assert "منقضی شده" in call.message.sent[-1].initial, call.message.sent
        assert len(calls) == calls_before + 1
        call = FakeCall("rb:cert:manual", OWNER)
        await botmod.cb_rb_cert_manual(call, FakeState())
        assert "منقضی شده" in call.message.sent[-1].initial

        # busy lock guard: does not hit the panel
        busy_state = rb_flow_state()
        busy_state.state = botmod.RebeccaFlow.rb_cert
        cert_creates_before = RB_STATE["cert_new_creates"]
        async with botmod.install_lock:
            call = FakeCall("rb:cert:panel", OWNER)
            await botmod.cb_rb_cert_panel(call, busy_state)
        assert RB_STATE["cert_new_creates"] == cert_creates_before
        assert call.answers == 1
    finally:
        botmod._start_rebecca_install = orig_start
        botmod._RB_CERT_FETCHING.clear()

    print("REBECCA_HANDLERS_OK")


# --------------------------------------------------------------------------- #
# 6. multi-panel storage, UI, registration pickers, issuing-panel enforcement
# --------------------------------------------------------------------------- #
import hashlib  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import zipfile  # noqa: E402

import backup as backupmod  # noqa: E402
from backup import (  # noqa: E402
    BackupError,
    create_backup,
    inspect_backup,
    list_backup_files,
    prune_backups,
    restore_backup,
)
from storage import Store  # noqa: E402


def test_multi_panel_storage():
    # legacy single-panel settings.json is migrated into panel #1 and mirrored
    legacy_dir = tempfile.mkdtemp(prefix="pg-legacy-")
    with open(os.path.join(legacy_dir, "settings.json"), "w", encoding="utf-8") as fh:
        json.dump(
            {
                "panel_url": "  https://old.example.com:8000/ ",
                "panel_username": " olduser ",
                "panel_password": " oldpass ",
                "panel_core_id": 2,
                "rebecca_panel_url": " https://rb-old.example.com:8000 ",
                "rebecca_panel_username": " rbuser ",
                "rebecca_panel_password": " rbpass ",
            },
            fh,
        )
    legacy = Store(legacy_dir, 123)
    ls = legacy.settings()
    assert len(ls["pasarguard_panels"]) == 1 and ls["pasarguard_panels"][0]["id"] == 1
    assert ls["pasarguard_panels"][0]["url"] == "https://old.example.com:8000/"
    assert ls["pasarguard_panels"][0]["username"] == "olduser"
    assert ls["pasarguard_panels"][0]["password"] == " oldpass "
    assert ls["pasarguard_panels"][0]["core_id"] == 2
    assert ls["pasarguard_default_panel_id"] == 1 and ls["pasarguard_next_panel_id"] == 2
    assert legacy.panel_configured() and legacy.panel_config() == {
        "url": "https://old.example.com:8000/",
        "username": "olduser",
        "password": " oldpass ",
        "core_id": 2,
    }
    assert len(ls["rebecca_panels"]) == 1 and ls["rebecca_panels"][0]["id"] == 1
    assert ls["rebecca_panels"][0]["username"] == "rbuser"
    assert ls["rebecca_default_panel_id"] == 1 and ls["rebecca_next_panel_id"] == 2
    assert legacy.rebecca_panel_config() == {
        "url": "https://rb-old.example.com:8000",
        "username": "rbuser",
        "password": " rbpass ",
    }

    # add/update/default/remove for PasarGuard panels
    second = legacy.add_panel(
        "pg", name=" Second ", url=" https://p2.example.com:8000 ",
        username=" u2 ", password="pw2", core_id=3,
    )
    assert second["id"] == 2 and second["name"] == "Second"
    assert second["url"] == "https://p2.example.com:8000" and second["core_id"] == 3
    assert legacy.settings()["pasarguard_next_panel_id"] == 3
    assert legacy.settings()["pasarguard_default_panel_id"] == 1
    assert len(legacy.configured_panels("pg")) == 2
    # legacy view still mirrors default #1 until default changes
    assert legacy.panel_config()["url"] == "https://old.example.com:8000/"
    assert legacy.set_default_panel("pasarguard", 2)
    assert legacy.settings()["panel_url"] == "https://p2.example.com:8000"
    assert legacy.settings()["panel_username"] == "u2"
    assert legacy.settings()["panel_core_id"] == 3
    updated = legacy.update_panel(
        "pasarguard", 2, name="Second B", url="https://p2b.example.com:9000",
        username="u2b", password="pw2b", core_id=5,
    )
    assert updated and updated["name"] == "Second B" and updated["core_id"] == 5
    assert legacy.panel_config()["url"] == "https://p2b.example.com:9000"
    for bad in (
        lambda: legacy.add_panel("pg", url=123),
        lambda: legacy.add_panel("pg", core_id=-1),
        lambda: legacy.add_panel("pg", core_id=True),
        lambda: legacy.update_panel("pg", 2, core_id=-2),
        lambda: legacy.update_panel("pg", 2, unknown="x"),
        lambda: legacy.update_panel("rebecca", 1, core_id=1),
    ):
        try:
            bad()
            raise AssertionError("invalid panel input accepted")
        except ValueError:
            pass
    assert legacy.update_panel("pg", 999, name="nope") is None
    assert legacy.get_panel("pg", 0) is None and legacy.get_panel("pg", True) is None
    assert legacy.get_panel("pg", "bad") is None
    assert not legacy.set_default_panel("pg", 999)
    assert not legacy.remove_panel("pg", 999)
    # incomplete panels are stored but excluded from configured selection
    incomplete = legacy.add_panel("pg", name="Incomplete", url="https://inc", core_id=0)
    assert incomplete["id"] == 3
    assert len(legacy.panels("pg")) == 3 and len(legacy.configured_panels("pg")) == 2
    # deleting the default moves the default to the first remaining panel
    assert legacy.remove_panel("pg", 2)
    assert legacy.settings()["pasarguard_default_panel_id"] == 1
    assert legacy.panel_config()["url"] == "https://old.example.com:8000/"
    assert legacy.settings()["pasarguard_next_panel_id"] == 4
    # IDs are never reused after deletion
    assert legacy.add_panel("pg", name="Next", url="https://next", username="u", password="p")["id"] == 4

    # Rebecca panels (two complete panels, default switching, legacy mirroring)
    rb2 = legacy.add_panel(
        "rebecca", name="RB Second", url="https://rb2.example.com:8000",
        username="rb2", password="rbpass2",
    )
    assert rb2["id"] == 2 and "core_id" not in rb2
    assert legacy.set_default_panel("rebecca", 2)
    assert legacy.rebecca_panel_config() == {
        "url": "https://rb2.example.com:8000", "username": "rb2", "password": "rbpass2",
    }
    assert legacy.update_panel("rebecca", 2, password="rbpass-new")["password"] == "rbpass-new"
    assert legacy.rebecca_panel_config()["password"] == "rbpass-new"
    assert len(legacy.configured_panels("rebecca")) == 2
    assert legacy.remove_panel("rebecca", 2)
    assert legacy.settings()["rebecca_default_panel_id"] == 1
    assert legacy.rebecca_panel_config()["url"] == "https://rb-old.example.com:8000"
    # clear resets IDs and legacy keys
    legacy.clear_panels("rebecca")
    assert legacy.panels("rebecca") == [] and not legacy.rebecca_panel_configured()
    assert legacy.settings()["rebecca_next_panel_id"] == 1
    assert legacy.rebecca_panel_config()["password"] == ""

    # legacy set_setting edits the default panel and mirrors back to legacy keys
    legacy.set_setting("panel_url", "https://changed.example.com:8000")
    assert legacy.get_panel("pasarguard", 1)["url"] == "https://changed.example.com:8000"
    assert legacy.settings()["panel_url"] == "https://changed.example.com:8000"

    # hand-edited/corrupt list entries are cleaned and de-duplicated
    dirty_dir = tempfile.mkdtemp(prefix="pg-dirty-")
    with open(os.path.join(dirty_dir, "settings.json"), "w", encoding="utf-8") as fh:
        json.dump(
            {
                "pasarguard_panels": [
                    {"id": 1, "name": "A", "url": "u1", "username": "x", "password": "p"},
                    {"id": 1, "name": "dup", "url": "u", "username": "x", "password": "p"},
                    {"id": "bad", "name": "bad"},
                    {"id": 2, "name": "", "url": "u2", "username": "x", "password": "p", "core_id": True},
                    {"id": 3, "name": "Incomplete", "url": "u3", "username": "", "password": ""},
                ],
                "pasarguard_default_panel_id": 999,
                "pasarguard_next_panel_id": 0,
            },
            fh,
        )
    dirty = Store(dirty_dir, 123)
    ds = dirty.settings()
    assert [p["id"] for p in ds["pasarguard_panels"]] == [1, 2, 3]
    assert ds["pasarguard_panels"][1]["name"] == "پنل 2"
    assert ds["pasarguard_panels"][1]["core_id"] == 0
    assert ds["pasarguard_default_panel_id"] == 1 and ds["pasarguard_next_panel_id"] == 4
    assert [p["id"] for p in dirty.configured_panels("pasarguard")] == [1, 2]
    print("MULTIPANEL_STORAGE_OK")


async def test_multi_panel_handlers():
    global BASE
    mdir = tempfile.mkdtemp(prefix="pg-multi-")
    mstore = Store(mdir, 123)
    old_store = botmod.store
    old_install = dict(botmod.LAST_INSTALL)
    old_rebecca = dict(botmod.LAST_REBECCA)
    old_fetching = set(botmod._RB_CERT_FETCHING)
    botmod.store = mstore
    botmod.LAST_INSTALL.clear()
    botmod.LAST_REBECCA.clear()
    botmod._RB_CERT_FETCHING.clear()
    try:
        pg1 = mstore.add_panel(
            "pasarguard", name="PG-A", url=BASE, username="admin",
            password="s3cret", core_id=0,
        )
        pg2 = mstore.add_panel(
            "pasarguard", name="PG-B", url=BASE + "/dashboard", username="admin",
            password="s3cret", core_id=0,
        )
        rb1 = mstore.add_panel(
            "rebecca", name="RB-A", url=BASE_RB, username="admin", password="rb-secret",
        )
        rb2 = mstore.add_panel(
            "rebecca", name="RB-B", url=BASE_RB + "/dashboard", username="admin",
            password="rb-secret",
        )
        assert pg1["id"] == 1 and pg2["id"] == 2 and rb1["id"] == 1 and rb2["id"] == 2

        # backup menu button exists for owners only, under the exact requested title
        owner_menu = [
            (b.text, b.callback_data)
            for row in botmod.main_menu_kb(True).inline_keyboard for b in row
        ]
        assert ("تنظیمات بکاپ", "backup:menu") in owner_menu, owner_menu
        plain_menu = [
            (b.text, b.callback_data)
            for row in botmod.main_menu_kb(False).inline_keyboard for b in row
        ]
        assert not any(cb == "backup:menu" for _text, cb in plain_menu), plain_menu

        # non-owner cannot see/manage panels
        call = FakeCall("panel:menu", ADMIN)
        await botmod.cb_panel_menu(call, FakeState())
        assert "فقط مالک" in call.message.sent[-1].initial and not call.message.edits

        # owner sees all panels (with names/URLs, never passwords)
        call = FakeCall("panel:menu", OWNER)
        await botmod.cb_panel_menu(call, FakeState())
        pg_summary, pg_markup = call.message.edits[-1]
        for needle in ("PG-A", "PG-B", BASE + "/dashboard"):
            assert needle in pg_summary, (needle, pg_summary)
        assert "s3cret" not in pg_summary, pg_summary
        pg_cbs = kb_callbacks(pg_markup)
        assert "panels:open:pg:1" in pg_cbs and "panels:open:pg:2" in pg_cbs, pg_cbs
        assert "panels:add" in pg_cbs and "panel:test" in pg_cbs, pg_cbs
        call = FakeCall("rbpanel:menu", OWNER)
        await botmod.cb_rbpanel_menu(call, FakeState())
        rb_summary, rb_markup = call.message.edits[-1]
        assert "RB-A" in rb_summary and "RB-B" in rb_summary, rb_summary
        assert "rb-secret" not in rb_summary
        rb_cbs = kb_callbacks(rb_markup)
        assert "panels:open:rb:1" in rb_cbs and "panels:open:rb:2" in rb_cbs, rb_cbs
        assert "panels:add" in rb_cbs and "rbpanel:test" in rb_cbs, rb_cbs

        # open a specific panel detail; callbacks carry the selected id
        call = FakeCall("panels:open:pg:2", OWNER)
        await botmod.cb_panels_open(call, FakeState())
        detail, detail_markup = call.message.edits[-1]
        assert "PG-B" in detail and BASE + "/dashboard" in detail, detail
        detail_cbs = kb_callbacks(detail_markup)
        for expected_cb in (
            "panels:edit:pg:2:name", "panels:edit:pg:2:url",
            "panels:edit:pg:2:user", "panels:edit:pg:2:pass",
            "panels:test:pg:2", "panels:default:pg:2", "panels:del:pg:2",
        ):
            assert expected_cb in detail_cbs, (expected_cb, detail_cbs)

        # add a panel via UI (name '-' -> automatic name, invalid URL rejected)
        state = FakeState()
        call = FakeCall("panels:add:pg", OWNER)
        await botmod.cb_panels_add(call, state)
        assert state.state == botmod.PanelFlow.waiting_name
        assert "نام پنل" in call.message.sent[-1].initial, call.message.sent[-1].initial
        msg = FakeMsg(OWNER)
        msg.text = "-"
        await botmod.step_panel_name(msg, state)
        assert state.state == botmod.PanelFlow.waiting_url
        assert state.data["new_name"] == ""
        bad = FakeMsg(OWNER)
        bad.text = "ftp://invalid"
        await botmod.step_panel_url(bad, state)
        assert "⚠️" in bad.sent[-1].initial and state.state == botmod.PanelFlow.waiting_url
        msg = FakeMsg(OWNER)
        msg.text = "panel-c.example.com:8000/dashboard/"
        await botmod.step_panel_url(msg, state)
        assert state.state == botmod.PanelFlow.waiting_username
        assert state.data["new_url"] == "https://panel-c.example.com:8000/dashboard"
        msg = FakeMsg(OWNER)
        msg.text = " cuser "
        await botmod.step_panel_username(msg, state)
        assert state.state == botmod.PanelFlow.waiting_password
        msg = FakeMsg(OWNER)
        msg.text = " cpass "
        await botmod.step_panel_password(msg, state)
        assert state.state is None and msg.deleted
        pg3 = mstore.panels("pasarguard")[-1]
        assert pg3["id"] == 3 and pg3["name"] == "پنل 3", pg3
        assert pg3["url"] == "https://panel-c.example.com:8000/dashboard"
        assert pg3["username"] == "cuser" and pg3["password"] == " cpass "
        assert "پنل 3" in msg.sent[-1].initial and "cpass" not in msg.sent[-1].initial

        # add a Rebecca panel via UI
        state = FakeState()
        call = FakeCall("panels:add:rb", OWNER)
        await botmod.cb_panels_add(call, state)
        assert state.state == botmod.RebeccaPanelFlow.waiting_name
        msg = FakeMsg(OWNER)
        msg.text = "RB-C"
        await botmod.step_rbpanel_name(msg, state)
        msg = FakeMsg(OWNER)
        msg.text = "rb-c.example.com:8000/dashboard/"
        await botmod.step_rbpanel_url(msg, state)
        assert state.state == botmod.RebeccaPanelFlow.waiting_username
        msg = FakeMsg(OWNER)
        msg.text = "rbadmin"
        await botmod.step_rbpanel_username(msg, state)
        msg = FakeMsg(OWNER)
        msg.text = "rb-c-secret"
        await botmod.step_rbpanel_password(msg, state)
        assert state.state is None and msg.deleted
        rb3 = mstore.panels("rebecca")[-1]
        assert rb3["id"] == 3 and rb3["name"] == "RB-C", rb3
        assert rb3["url"] == "https://rb-c.example.com:8000/dashboard"
        assert rb3["username"] == "rbadmin" and rb3["password"] == "rb-c-secret"

        # edit an existing panel (name) via UI
        state = FakeState()
        call = FakeCall("panels:edit:pg:2:name", OWNER)
        await botmod.cb_panels_edit(call, state)
        assert state.state == botmod.PanelFlow.waiting_name and state.data["panel_id"] == 2
        msg = FakeMsg(OWNER)
        msg.text = "PG-B2"
        await botmod.step_panel_name(msg, state)
        assert state.state is None
        assert mstore.get_panel("pasarguard", 2)["name"] == "PG-B2"
        assert "PG-B2" in msg.sent[-1].initial

        # default selection updates panel_detail and the legacy mirror
        call = FakeCall("panels:default:pg:2", OWNER)
        await botmod.cb_panels_default(call, FakeState())
        assert mstore.default_panel("pasarguard")["id"] == 2
        assert mstore.settings()["panel_url"] == BASE + "/dashboard"
        assert "پیش‌فرض: ✅ بله" in call.message.edits[-1][0], call.message.edits[-1][0]

        # connection test works against the selected panel (with /dashboard fallback)
        call = FakeCall("panels:test:pg:2", OWNER)
        await botmod.cb_panels_test(call)
        pg_test_text = call.message.sent[-1].edits[-1][0]
        assert "اتصال موفق" in pg_test_text and "PG-B2" in pg_test_text, pg_test_text
        call = FakeCall("panels:test:rb:2", OWNER)
        await botmod.cb_panels_test(call)
        rb_test_text = call.message.sent[-1].edits[-1][0]
        assert "اتصال موفق" in rb_test_text and "RB-B" in rb_test_text, rb_test_text
        # non-owner cannot test
        call = FakeCall("panels:test:pg:2", ADMIN)
        await botmod.cb_panels_test(call)
        assert "فقط مالک" in call.message.sent[-1].initial and not call.message.edits

        # delete panel #3 via confirmation flow
        call = FakeCall("panels:del:pg:3", OWNER)
        await botmod.cb_panels_delete(call, FakeState())
        conf_text, conf_kb = call.message.edits[-1]
        assert "پنل 3" in conf_text and "panels:delyes:pg:3" in kb_callbacks(conf_kb)
        call = FakeCall("panels:delyes:pg:3", OWNER)
        await botmod.cb_panels_delete_yes(call, FakeState())
        assert mstore.get_panel("pasarguard", 3) is None
        assert "پنل 3" not in call.message.edits[-1][0]

        # incomplete panels are stored but never offered in the picker
        incomplete = mstore.add_panel(
            "pasarguard", name="PG-Incomplete", url="https://incomplete",
            username="", password="",
        )
        assert incomplete["id"] == 4 and not mstore.panel_is_complete(incomplete)

        # --- PasarGuard registration picker + explicit + legacy default ----------
        def install_result(name, host):
            return InstallResult(
                node_name=name, host=host, ssh_port=22, service_port=62050,
                api_port=62051, api_key=str(uuid.uuid4()), cert_pem=CERT,
                cert_path=f"/var/lib/{name}/certs/ssl_cert.pem",
                service_name=f"{name}-service", service_state="active",
                container=f"pg-{name}",
            )

        res_a = install_result("multi-a", "10.1.1.1")
        botmod.LAST_INSTALL[OWNER] = res_a
        call = FakeCall("pg:panel", OWNER)
        await botmod.cb_pg_panel(call, FakeState())
        picker_text, picker_markup = call.message.sent[-1].initial, call.message.sent[-1].reply_markup
        assert "PG-A" in picker_text and "PG-B2" in picker_text, picker_text
        picker_cbs = kb_callbacks(picker_markup)
        assert "pg:panel:pick:1" in picker_cbs and "pg:panel:pick:2" in picker_cbs, picker_cbs
        assert "pg:panel:pick:4" not in picker_cbs, picker_cbs
        assert "pg:panel:go" not in picker_cbs, picker_cbs

        call = FakeCall("pg:panel:pick:999", OWNER)
        await botmod.cb_pg_panel_pick(call, FakeState())
        assert "پیدا نشد" in call.message.sent[-1].initial
        assert "pg:panel:pick:1" in kb_callbacks(call.message.sent[-1].reply_markup)

        call = FakeCall("pg:panel:pick:2", OWNER)
        await botmod.cb_pg_panel_pick(call, FakeState())
        preview_text, preview_markup = call.message.sent[-1].initial, call.message.sent[-1].reply_markup
        assert "multi-a" in preview_text and "PG-B2" in preview_text, preview_text
        assert BASE + "/dashboard" in preview_text, preview_text
        assert "pg:panel:go:2" in kb_callbacks(preview_markup)

        creates_before = len(STATE["creates"])
        call = FakeCall("pg:panel:go:2", OWNER)
        await botmod.cb_pg_panel_go(call, FakeState())
        assert len(STATE["creates"]) == creates_before + 1
        assert STATE["creates"][-1]["name"] == "multi-a"
        assert OWNER not in botmod.LAST_INSTALL
        hist = [h for h in mstore.history(50) if h.get("node_name") == "multi-a"]
        assert hist and hist[-1]["panel_id"] == 2 and hist[-1]["panel_name"] == "PG-B2", hist
        assert "نود در پنل ثبت شد" in call.message.sent[-1].edits[-1][0]

        # legacy callback without id still registers in the default panel (#2)
        res_b = install_result("multi-b", "10.1.1.2")
        botmod.LAST_INSTALL[OWNER] = res_b
        call = FakeCall("pg:panel:go", OWNER)
        await botmod.cb_pg_panel_go(call, FakeState())
        assert OWNER not in botmod.LAST_INSTALL
        hist_b = [h for h in mstore.history(50) if h.get("node_name") == "multi-b"]
        assert hist_b and hist_b[-1]["panel_id"] == 2, hist_b
        assert "نود در پنل ثبت شد" in call.message.sent[-1].edits[-1][0]

        # --- Rebecca registration: manual picker, panel-issued rules, legacy go ---
        def rb_result(name, host, **kw):
            fields = dict(
                node_name=name, host=host, ssh_port=22, service_port=62050,
                api_port=62051, channel="latest", version="v-test",
                xray_version="x-test", cert_pem=CERT, cert_path=f"/tmp/{name}.pem",
                service_name=f"{name}.service", service_state="active",
                reinstalled=False, cert_key_pem=RB_PENDING_KEY,
            )
            fields.update(kw)
            return RebeccaResult(**fields)

        manual = rb_result("rb-multi-manual", "10.2.2.1", cert_source="manual")
        botmod.LAST_REBECCA[OWNER] = manual
        call = FakeCall("rb:panel", OWNER)
        await botmod.cb_rb_panel(call, FakeState())
        pick_text, pick_markup = call.message.sent[-1].initial, call.message.sent[-1].reply_markup
        assert "RB-A" in pick_text and "RB-B" in pick_text and "RB-C" in pick_text, pick_text
        pick_cbs = kb_callbacks(pick_markup)
        for rb in (rb1, rb2, rb3):
            assert f"rb:panel:pick:{rb['id']}" in pick_cbs, pick_cbs
        assert "rb:panel:go" not in pick_cbs, pick_cbs
        call = FakeCall("rb:panel:pick:999", OWNER)
        await botmod.cb_rb_panel_pick(call, FakeState())
        assert "پیدا نشد" in call.message.sent[-1].initial
        call = FakeCall(f"rb:panel:pick:{rb1['id']}", OWNER)
        await botmod.cb_rb_panel_pick(call, FakeState())
        preview_text = call.message.sent[-1].initial
        assert "rb-multi-manual" in preview_text and "RB-A" in preview_text, preview_text
        assert f"rb:panel:go:{rb1['id']}" in kb_callbacks(call.message.sent[-1].reply_markup)
        creates_before = len(RB_STATE["creates"])
        call = FakeCall(f"rb:panel:go:{rb1['id']}", OWNER)
        await botmod.cb_rb_panel_go(call, FakeState())
        assert len(RB_STATE["creates"]) == creates_before + 1, call.message.sent[-1].edits
        assert RB_STATE["creates"][-1]["name"] == "rb-multi-manual"
        assert OWNER not in botmod.LAST_REBECCA
        hist = [h for h in mstore.history(60) if h.get("node_name") == "rb-multi-manual"]
        assert hist and hist[-1]["panel_id"] == rb1["id"], hist

        # panel-sourced cert: issuing panel wins over default and cannot be changed
        token = "pnd-multi-issue"
        RB_STATE["pending"][token] = {
            "certificate": CERT, "certificate_key": RB_PENDING_KEY,
            "expires_at": time.time() + 1800,
        }
        issued = rb_result(
            "rb-multi-issued", "10.2.2.2", cert_source="panel",
            cert_key_pem="", cert_token=token, cert_panel_id=rb2["id"],
        )
        botmod.LAST_REBECCA[OWNER] = issued
        call = FakeCall("rb:panel", OWNER)
        await botmod.cb_rb_panel(call, FakeState())
        issued_text, issued_markup = call.message.sent[-1].initial, call.message.sent[-1].reply_markup
        assert "RB-B" in issued_text and "گواهی این نود از همین پنل" in issued_text, issued_text
        assert f"rb:panel:go:{rb2['id']}" in kb_callbacks(issued_markup)
        assert "rb:panel:pick:" not in " ".join(kb_callbacks(issued_markup))
        # choosing another panel is rejected (explicit go, pick, and manual pick callback)
        creates_before = len(RB_STATE["creates"])
        for cb_data, handler in (
            (f"rb:panel:go:{rb1['id']}", botmod.cb_rb_panel_go),
            (f"rb:panel:pick:{rb1['id']}", botmod.cb_rb_panel_pick),
            ("rb:panel:go", botmod.cb_rb_panel_go),
        ):
            pass
        call = FakeCall(f"rb:panel:go:{rb1['id']}", OWNER)
        await botmod.cb_rb_panel_go(call, FakeState())
        assert "همان پنل" in call.message.sent[-1].initial
        call = FakeCall(f"rb:panel:pick:{rb1['id']}", OWNER)
        await botmod.cb_rb_panel_pick(call, FakeState())
        assert "همان پنل" in call.message.sent[-1].initial
        assert len(RB_STATE["creates"]) == creates_before
        assert OWNER in botmod.LAST_REBECCA
        # legacy no-id go routes to the issuing panel (#2), not the default (#1)
        call = FakeCall("rb:panel:go", OWNER)
        await botmod.cb_rb_panel_go(call, FakeState())
        assert len(RB_STATE["creates"]) == creates_before + 1
        assert RB_STATE["creates"][-1]["name"] == "rb-multi-issued"
        assert RB_STATE["creates"][-1].get("certificate_token") == token
        assert OWNER not in botmod.LAST_REBECCA
        hist = [h for h in mstore.history(60) if h.get("node_name") == "rb-multi-issued"]
        assert hist and hist[-1]["panel_id"] == rb2["id"], hist

        # panel-sourced cert whose issuing panel is missing/incomplete must NOT
        # silently fall back to another panel (neither preview nor go/pick).
        missing = rb_result(
            "rb-multi-missing", "10.2.2.3", cert_source="panel",
            cert_token="pnd-whatever", cert_panel_id=9999,
        )
        botmod.LAST_REBECCA[OWNER] = missing
        for cb_data, handler, needs_state in (
            ("rb:panel", botmod.cb_rb_panel, True),
            ("rb:panel:go", botmod.cb_rb_panel_go, True),
            (f"rb:panel:go:{rb1['id']}", botmod.cb_rb_panel_go, True),
            (f"rb:panel:pick:{rb1['id']}", botmod.cb_rb_panel_pick, True),
        ):
            call = FakeCall(cb_data, OWNER)
            await handler(call, FakeState())
            text = call.message.sent[-1].initial
            assert "پنل صادرکننده گواهی در تنظیمات نیست" in text, (cb_data, text)
            assert not any(
                cb.startswith("rb:panel:go") or cb.startswith("rb:panel:pick")
                for cb in kb_callbacks(call.message.sent[-1].reply_markup)
            ), (cb_data, kb_callbacks(call.message.sent[-1].reply_markup))
        assert len(RB_STATE["creates"]) == creates_before + 1
        assert OWNER in botmod.LAST_REBECCA
        botmod.LAST_REBECCA.pop(OWNER, None)

        # --- Rebecca certificate flow: multi-panel picker + issuing id -----------
        calls = []

        async def fake_start(anchor, st_):
            calls.append((anchor, await st_.get_data()))

        orig_start = botmod._start_rebecca_install
        orig_client_for = botmod._rebecca_panel_client_for
        seen_panels = []

        def recording_client_for(panel):
            seen_panels.append(panel)
            return orig_client_for(panel)

        botmod._start_rebecca_install = fake_start
        botmod._rebecca_panel_client_for = recording_client_for
        try:
            state = FakeState()
            state.data.update({
                "node_name": "rb-cert-multi", "channel": "latest",
                "host": "10.2.2.4", "ssh_port": 22, "password": "pw",
                "service_port": 62050, "api_port": 62051,
            })
            state.state = botmod.RebeccaFlow.rb_cert
            cert_creates_before = RB_STATE["cert_new_creates"]
            call = FakeCall("rb:cert:panel", OWNER)
            await botmod.cb_rb_cert_panel(call, state)
            assert not calls and not seen_panels
            assert RB_STATE["cert_new_creates"] == cert_creates_before
            pick_text, pick_markup = call.message.edits[-1]
            assert "انتخاب پنل Rebecca" in pick_text, pick_text
            p_cbs = kb_callbacks(pick_markup)
            for rb in (rb1, rb2, rb3):
                assert f"rb:cert:panel:{rb['id']}" in p_cbs, p_cbs
            assert state.state == botmod.RebeccaFlow.rb_cert
            # invalid selection re-renders the picker and never fetches
            call = FakeCall("rb:cert:panel:999", OWNER)
            await botmod.cb_rb_cert_panel_pick(call, state)
            assert call.answers == 1 and not calls and not seen_panels
            assert "انتخاب پنل Rebecca" in call.message.edits[-1][0]
            # choose RB-B: cert is fetched from that panel and its id is stored
            call = FakeCall(f"rb:cert:panel:{rb2['id']}", OWNER)
            await botmod.cb_rb_cert_panel_pick(call, state)
            assert seen_panels and seen_panels[-1]["id"] == rb2["id"], seen_panels
            assert seen_panels[-1]["url"] == rb2["url"]
            assert len(calls) == 1, calls
            panel_data = calls[-1][1]
            assert panel_data["cert_source"] == "panel", panel_data
            assert panel_data["cert_panel_id"] == rb2["id"], panel_data
            assert panel_data["cert_token"].startswith("pnd-"), panel_data
            assert panel_data["bundle"].strip()
            assert "در حال دریافت" in call.message.edits[0][0]
            assert "دریافت شد" in call.message.edits[-1][0]
            assert RB_STATE["cert_new_creates"] == cert_creates_before + 1
        finally:
            botmod._start_rebecca_install = orig_start
            botmod._rebecca_panel_client_for = orig_client_for

        # cert_panel_id survives persistence + restore reload and runner input
        persisted = rb_result(
            "rb-persist", "10.2.2.5", cert_source="panel",
            cert_token="tok-persist", cert_panel_id=rb2["id"],
        )
        botmod._remember_rebecca_install(OWNER, persisted)
        saved = mstore.last_installs("rebecca")[OWNER]
        assert saved["cert_panel_id"] == rb2["id"] and saved["cert_source"] == "panel"
        botmod.LAST_REBECCA.pop(OWNER, None)
        botmod._restore_last_installs()
        assert botmod.LAST_REBECCA[OWNER].cert_panel_id == rb2["id"]
        assert botmod.LAST_REBECCA[OWNER].cert_source == "panel"
        botmod.LAST_REBECCA.pop(OWNER, None)
        mstore.pop_last_install(OWNER, kind="rebecca")
        from ssh_runner import RebeccaRunner, RebeccaTarget  # noqa: E402

        runner = RebeccaRunner(
            RebeccaTarget(node_name="rbm", host="198.51.100.8"),
            bundle=f"{CERT}\n{RB_PENDING_KEY}\n", cert_token="tok-runner",
            cert_source="panel", cert_panel_id=rb2["id"],
        )
        assert runner._cert_source == "panel" and runner._cert_panel_id == rb2["id"]
        assert runner._cert_token == "tok-runner"
        # every panel-sourced result exposes the field and defaults to 0 otherwise
        assert manual.cert_panel_id == 0
        assert persisted.cert_panel_id == rb2["id"]
    finally:
        botmod.store = old_store
        botmod.LAST_INSTALL.clear()
        botmod.LAST_INSTALL.update(old_install)
        botmod.LAST_REBECCA.clear()
        botmod.LAST_REBECCA.update(old_rebecca)
        botmod._RB_CERT_FETCHING.clear()
        botmod._RB_CERT_FETCHING.update(old_fetching)
    print("MULTIPANEL_HANDLERS_OK")


async def test_ui_navigation_and_logs_security():
    old_store = botmod.store
    ui_dir = tempfile.mkdtemp(prefix="pg-ui-")
    ui_store = Store(ui_dir, 123)
    botmod.store = ui_store
    try:
        # unified panels home: owner-only, shows both kinds and the add chooser entry
        state = FakeState()
        state.state = "stale"
        call = FakeCall("panels:menu", OWNER)
        await botmod.cb_panels_menu(call, state)
        assert state.state is None
        text, markup = call.message.edits[-1]
        assert "پنل‌ها" in text and "PasarGuard" in text and "Rebecca" in text, text
        cbs = kb_callbacks(markup)
        for cb in ("panel:menu", "rbpanel:menu", "panels:add", "menu:settings", "menu:main"):
            assert cb in cbs, (cb, cbs)
        call = FakeCall("panels:menu", ADMIN)
        await botmod.cb_panels_menu(call, FakeState())
        assert "فقط مالک" in call.message.sent[-1].initial and not call.message.edits

        # panels:add asks which panel kind first; owner-only
        state = FakeState()
        call = FakeCall("panels:add", OWNER)
        await botmod.cb_panels_add_choose(call, state)
        add_text, add_markup = call.message.edits[-1]
        assert "چه پنلی" in add_text, add_text
        add_cbs = kb_callbacks(add_markup)
        assert "panels:add:pg" in add_cbs and "panels:add:rb" in add_cbs, add_cbs
        assert "panels:menu" in add_cbs, add_cbs
        assert "panel:menu" not in add_cbs and "rbpanel:menu" not in add_cbs, add_cbs
        call = FakeCall("panels:add", ADMIN)
        await botmod.cb_panels_add_choose(call, FakeState())
        assert "فقط مالک" in call.message.sent[-1].initial and not call.message.edits

        # nodes:new asks which node kind first; available to owners and admins
        for user in (OWNER, ADMIN):
            state = FakeState()
            state.state = "stale"
            call = FakeCall("nodes:new", user)
            await botmod.cb_nodes_new(call, state)
            assert state.state is None
            node_text, node_markup = call.message.edits[-1]
            assert "افزودن نود" in node_text and "نوع نود" in node_text, node_text
            node_cbs = kb_callbacks(node_markup)
            assert "pg:new" in node_cbs and "rb:new" in node_cbs, node_cbs
            assert "menu:main" in node_cbs, node_cbs
            assert "panel:menu" not in node_cbs and "panels:menu" not in node_cbs, node_cbs

        # Logs live under Settings and are owner-only end-to-end
        call = FakeCall("menu:logs", ADMIN)
        await botmod.cb_menu_logs(call, FakeState())
        assert "فقط مالک" in call.message.sent[-1].initial and not call.message.edits
        state = FakeState()
        state.state = "stale"
        call = FakeCall("menu:logs", OWNER)
        await botmod.cb_menu_logs(call, state)
        assert state.state is None
        _logs_text, logs_markup = call.message.edits[-1]
        logs_cbs = kb_callbacks(logs_markup)
        assert "logs:bot" in logs_cbs and "logs:history" in logs_cbs, logs_cbs
        assert "menu:settings" in logs_cbs and "menu:main" not in logs_cbs, logs_cbs
        for cb_data, handler in (
            ("logs:bot", botmod.cb_logs_bot),
            ("logs:history", botmod.cb_logs_history),
            ("logs:lastfail", botmod.cb_logs_lastfail),
        ):
            call = FakeCall(cb_data, ADMIN)
            await handler(call)
            assert "فقط مالک" in call.message.sent[-1].initial, (cb_data, call.message.sent)
            assert not call.message.edits, (cb_data, call.message.edits)
        msg = FakeMsg(ADMIN)
        msg.text = "/logs"
        await botmod.cmd_logs(msg)
        assert "فقط مالک" in msg.sent[-1].initial, msg.sent
        msg = FakeMsg(OWNER)
        msg.text = "/logs"
        await botmod.cmd_logs(msg)
        assert msg.sent and "فقط مالک" not in msg.sent[-1].initial, msg.sent

        # default-port settings are fully gone from storage, text and keyboards
        assert "default_service_port" not in ui_store.settings()
        assert "default_api_port" not in ui_store.settings()
        assert "پورت پیش‌فرض" not in botmod.settings_text()
        assert "پورت پیش‌فرض" not in botmod.main_menu_text()
        assert "default_service_port" not in botmod.settings_text()
        assert "default_api_port" not in botmod.settings_text()
        for row in botmod.settings_kb().inline_keyboard:
            for button in row:
                assert "پورت پیش‌فرض" not in button.text, button.text
                assert "Default" not in button.text, button.text
    finally:
        botmod.store = old_store
    print("UI_NAVIGATION_AND_LOG_SECURITY_OK")


import copy  # noqa: E402


_PY_TEST_FILES = (
    "bot.py", "storage.py", "ssh_runner.py", "monitor.py",
    "panel.py", "rebecca_panel.py", "backup.py",
)


def _write_text(path, content, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    if mode is not None:
        os.chmod(path, mode)


def _make_project(version=1, include_env=True, include_history=False, data_overrides=None):
    root = tempfile.mkdtemp(prefix="pg-bk-proj-")
    data = os.path.join(root, "data")
    os.makedirs(data)
    for name in _PY_TEST_FILES:
        _write_text(os.path.join(root, name), f"# test module {name}\nVALUE = {version}\n")
    _write_text(os.path.join(root, "requirements.txt"), "aiogram\n")
    _write_text(os.path.join(root, "README.md"), "# test readme\n")
    _write_text(os.path.join(root, "setup-vps.sh"), "#!/usr/bin/env bash\necho ok\n", 0o755)
    _write_text(os.path.join(root, "auto-node.service"), "[Service]\nExecStart=/bin/true\n")
    _write_text(os.path.join(root, ".env.example"), "BOT_TOKEN=\n")
    _write_text(os.path.join(root, ".gitignore"), ".env\nvenv/\n")
    if include_env:
        _write_text(
            os.path.join(root, ".env"),
            f"BOT_TOKEN=secret-{version}\nADMIN_ID=1\n",
            0o600,
        )
    # decoys that must never be backed up / restored
    _write_text(os.path.join(root, "bot.py.bak"), "old backup copy\n")
    _write_text(os.path.join(root, "manifest.json"), "{}\n")
    _write_text(os.path.join(root, "__pycache__", "bot.cpython-310.pyc"), "cache")
    data_files = {
        "admins.json": {"1": {"added_by": 1, "added_at": 100}},
        "settings.json": {"log_level": "INFO", "version": version},
        "servers.json": {
            "198.51.100.10:22": {
                "host": "198.51.100.10", "ssh_port": 22, "password": "ssh-secret",
            }
        },
        "last_install.json": {"1": {"node_name": "n1", "host": "198.51.100.10"}},
        "monitor_state.json": {"198.51.100.10:22": {"last_ok": True}},
    }
    if include_history:
        data_files["history.json"] = [{"ts": 100, "node_name": "n1", "status": "ok"}]
    if data_overrides:
        data_files.update(data_overrides)
    for name, obj in data_files.items():
        if obj is None:
            continue
        _write_text(os.path.join(data, name), json.dumps(obj, ensure_ascii=False))
    _write_text(os.path.join(data, "bot.log"), f"log-{version}\n")
    _write_text(
        os.path.join(data, "backup_state.json"),
        json.dumps({"last_sent_at": 123}),
    )
    _write_text(os.path.join(data, "unknown.json"), "not a restorable data file\n")
    _write_text(
        os.path.join(data, "backups", "auto-node-backup-old.zip"), "old archive\n"
    )
    return root, data


async def test_rebecca_cert_swap_helpers():
    import base64 as _base64
    import re as _re

    import ssh_runner as sshmod

    target = RebeccaTarget(
        node_name="rbmock",
        host="198.51.100.77",
        ssh_port=2222,
        password="pw",
        channel="latest",
        service_port=62050,
        api_port=62051,
    )
    OLD_CERT = "-----BEGIN CERTIFICATE-----\nOLDCERT\n-----END CERTIFICATE-----\n"
    OLD_KEY = "-----BEGIN PRIVATE KEY-----\nOLDKEY\n-----END PRIVATE KEY-----\n"
    NEW_CERT = "-----BEGIN CERTIFICATE-----\nNEWCERT\n-----END CERTIFICATE-----\n"
    NEW_KEY = "-----BEGIN PRIVATE KEY-----\nNEWKEY\n-----END PRIVATE KEY-----\n"

    class FakeConn:
        def __init__(self, number):
            self.number = number
            self.closed = False
            self.waited = False

        def close(self):
            self.closed = True

        async def wait_closed(self):
            self.waited = True

    opened = []
    files = {}
    state = {}

    async def fake_open(t):
        assert t is target
        conn = FakeConn(len(opened) + 1)
        opened.append(conn)
        return conn

    async def fake_run(conn, command, timeout=30.0):
        if command.startswith("cat "):
            path = command[4:].strip()
            if files.get(path):
                return files[path], "", 0
            return "", f"cat: {path}: No such file or directory", 1
        if command.startswith("mkdir -p "):
            state["install_calls"] += 1
            call_no = state["install_calls"]
            if call_no in state["fail_install_calls"]:
                return "", "disk full (simulated)", 1
            values = _re.findall(r"echo ([A-Za-z0-9+/=]+) \| base64 -d", command)
            assert len(values) == 2, command
            files[target.cert_path] = _base64.b64decode(values[0]).decode()
            files[target.key_path] = _base64.b64decode(values[1]).decode()
            return "", "", 0
        if command.startswith("systemctl restart "):
            if state["fail_restart_once"]:
                state["fail_restart_once"] = False
                state["restart_fail"] += 1
                return "", "restart failed (simulated)", 1
            state["restart_ok"] += 1
            return "", "", 0
        if command.startswith("systemctl is-active "):
            return "active\n", "", 0
        if command.startswith("journalctl "):
            return "log line\n", "", 0
        raise AssertionError(f"unexpected ssh command: {command}")

    def reset():
        opened.clear()
        files.clear()
        state.clear()
        state.update(
            {
                "install_calls": 0,
                "fail_install_calls": set(),
                "fail_restart_once": False,
                "restart_ok": 0,
                "restart_fail": 0,
            }
        )

    def assert_closed():
        assert opened and all(c.closed and c.waited for c in opened), [
            (c.closed, c.waited) for c in opened
        ]

    orig_open = sshmod._open_rebecca_ssh
    orig_run = sshmod._rebecca_ssh_run
    sshmod._open_rebecca_ssh = fake_open
    sshmod._rebecca_ssh_run = fake_run
    try:
        # invalid new PEM is rejected before opening SSH
        reset()
        try:
            await sshmod.swap_rebecca_certificate(target, "not a cert", NEW_KEY)
            raise AssertionError("invalid new certificate should fail")
        except RebeccaError as exc:
            assert "معتبر نیست" in str(exc), str(exc)
        assert not opened

        # missing current certificate / key on the new server
        reset()
        files[target.cert_path] = ""
        files[target.key_path] = OLD_KEY
        try:
            await sshmod.swap_rebecca_certificate(target, NEW_CERT, NEW_KEY)
            raise AssertionError("missing current cert should fail")
        except RebeccaError as exc:
            assert "گواهی فعلی نود جدید روی سرور پیدا نشد" in str(exc), str(exc)
        assert state["install_calls"] == 0 and len(opened) == 1
        assert_closed()

        reset()
        files[target.cert_path] = OLD_CERT
        files[target.key_path] = ""
        try:
            await sshmod.swap_rebecca_certificate(target, NEW_CERT, NEW_KEY)
            raise AssertionError("missing current key should fail")
        except RebeccaError as exc:
            assert "کلید خصوصی فعلی نود جدید روی سرور پیدا نشد" in str(exc), str(exc)
        assert state["install_calls"] == 0 and len(opened) == 1
        assert_closed()

        # successful swap keeps old pair in the backup and replaces files
        reset()
        files[target.cert_path] = OLD_CERT
        files[target.key_path] = OLD_KEY
        backup = await sshmod.swap_rebecca_certificate(target, NEW_CERT, NEW_KEY)
        assert files[target.cert_path] == NEW_CERT, files
        assert files[target.key_path] == NEW_KEY, files
        assert state["install_calls"] == 1 and state["restart_ok"] == 1, state
        assert backup.node_name == target.node_name and backup.host == target.host
        assert backup.ssh_port == target.ssh_port
        assert backup.cert_pem == OLD_CERT and backup.key_pem == OLD_KEY
        assert len(opened) == 1
        assert_closed()

        # restore puts the original pair back and restarts the service
        await sshmod.restore_rebecca_certificate(target, backup)
        assert files[target.cert_path] == OLD_CERT, files
        assert files[target.key_path] == OLD_KEY, files
        assert state["install_calls"] == 2 and state["restart_ok"] == 2, state
        assert len(opened) == 2
        assert_closed()

        # failure installing the new pair rolls the original pair back
        reset()
        files[target.cert_path] = OLD_CERT
        files[target.key_path] = OLD_KEY
        state["fail_install_calls"] = {1}
        try:
            await sshmod.swap_rebecca_certificate(target, NEW_CERT, NEW_KEY)
            raise AssertionError("install failure should fail")
        except RebeccaError as exc:
            assert "نوشتن گواهی و کلید خصوصی روی سرور نود جدید ناموفق بود" in str(exc), str(exc)
            assert "disk full (simulated)" in str(exc), str(exc)
        assert files[target.cert_path] == OLD_CERT and files[target.key_path] == OLD_KEY
        assert state["install_calls"] == 2 and state["restart_ok"] == 1, state
        assert len(opened) == 1
        assert_closed()

        # failure restarting after the swap rolls the original pair back
        reset()
        files[target.cert_path] = OLD_CERT
        files[target.key_path] = OLD_KEY
        state["fail_restart_once"] = True
        try:
            await sshmod.swap_rebecca_certificate(target, NEW_CERT, NEW_KEY)
            raise AssertionError("restart failure should fail")
        except RebeccaError as exc:
            assert "ری‌استارت سرویس rbmock.service ناموفق بود" in str(exc), str(exc)
            assert "restart failed (simulated)" in str(exc), str(exc)
        assert files[target.cert_path] == OLD_CERT and files[target.key_path] == OLD_KEY
        assert state["install_calls"] == 2, state
        assert state["restart_fail"] == 1 and state["restart_ok"] == 1, state
        assert len(opened) == 1
        assert_closed()

        # rollback failure is reported and leaves the new pair in place
        reset()
        files[target.cert_path] = OLD_CERT
        files[target.key_path] = OLD_KEY
        state["fail_install_calls"] = {2}
        state["fail_restart_once"] = True
        try:
            await sshmod.swap_rebecca_certificate(target, NEW_CERT, NEW_KEY)
            raise AssertionError("restart + rollback failure should fail")
        except RebeccaError as exc:
            assert "ری‌استارت سرویس rbmock.service ناموفق بود" in str(exc), str(exc)
            assert "بازگردانی گواهی قبلی سرور جدید هم ناموفق بود" in str(exc), str(exc)
            assert "disk full (simulated)" in str(exc), str(exc)
        assert files[target.cert_path] == NEW_CERT and files[target.key_path] == NEW_KEY
        assert state["install_calls"] == 2, state
        assert state["restart_fail"] == 1 and state["restart_ok"] == 0, state
        assert len(opened) == 1
        assert_closed()

        # restore failure raises and closes the connection
        reset()
        files[target.cert_path] = OLD_CERT
        files[target.key_path] = OLD_KEY
        state["fail_install_calls"] = {1}
        direct_backup = sshmod.RebeccaCertificateBackup(
            node_name=target.node_name,
            host=target.host,
            ssh_port=target.ssh_port,
            cert_pem=OLD_CERT,
            key_pem=OLD_KEY,
        )
        try:
            await sshmod.restore_rebecca_certificate(target, direct_backup)
            raise AssertionError("restore install failure should fail")
        except RebeccaError as exc:
            assert "نوشتن گواهی و کلید خصوصی روی سرور نود جدید ناموفق بود" in str(exc), str(exc)
        assert files[target.cert_path] == OLD_CERT and files[target.key_path] == OLD_KEY
        assert state["install_calls"] == 1 and state["restart_ok"] == 0, state
        assert len(opened) == 1
        assert_closed()
    finally:
        sshmod._open_rebecca_ssh = orig_open
        sshmod._rebecca_ssh_run = orig_run
    print("REBECCA_CERT_SWAP_OK")


async def test_panel_replace():
    import copy as _copy

    saved_pg_state = _copy.deepcopy(STATE)
    saved_rb_state = _copy.deepcopy(RB_STATE)
    saved_store = botmod.store
    saved_last_install = dict(botmod.LAST_INSTALL)
    saved_last_rebecca = dict(botmod.LAST_REBECCA)
    saved_fetching = set(botmod._RB_CERT_FETCHING)
    saved_sessions = dict(botmod.SESSIONS)

    saved_pg_wait = PasarGuardPanel.wait_connected
    saved_rb_wait = RebeccaPanel.wait_connected
    orig_swap = botmod.swap_rebecca_certificate
    orig_restore = botmod.restore_rebecca_certificate
    orig_rb_client_for = botmod._rebecca_panel_client_for

    async def fast_pg_wait(self, node_id, timeout=15.0):
        await self.get_node(node_id)
        return await self.get_node(node_id)

    async def fast_rb_wait(self, node_id, timeout=15.0):
        await self.get_node(node_id)
        return await self.get_node(node_id)

    swap_calls = []
    restore_calls = []
    swap_mode = {"error": None}
    restore_mode = {"error": None}

    async def fake_swap(target, cert_pem, key_pem):
        swap_calls.append((target, cert_pem, key_pem))
        if swap_mode["error"] is not None:
            raise swap_mode["error"]
        return SimpleNamespace(
            node_name=target.node_name,
            host=target.host,
            ssh_port=target.ssh_port,
            cert_pem="-----BEGIN CERTIFICATE-----\nOLDNEWSERVER\n-----END CERTIFICATE-----\n",
            key_pem="-----BEGIN PRIVATE KEY-----\nOLDNEWSERVERKEY\n-----END PRIVATE KEY-----\n",
        )

    async def fake_restore(target, backup):
        restore_calls.append((target, backup))
        if restore_mode["error"] is not None:
            raise restore_mode["error"]

    mdir = tempfile.mkdtemp(prefix="pg-replace-")
    mstore = Store(mdir, OWNER)
    pg_panel = mstore.add_panel(
        "pasarguard",
        name="PG-Replace",
        url=BASE,
        username="admin",
        password="s3cret",
        core_id=0,
    )
    rb_panel = mstore.add_panel(
        "rebecca",
        name="RB-Replace",
        url=BASE_RB,
        username="admin",
        password="rb-secret",
    )
    pid = pg_panel["id"]
    rpid = rb_panel["id"]

    def pg_pending(res):
        botmod.LAST_INSTALL.clear()
        mstore.pop_last_install(OWNER)
        botmod._remember_install(OWNER, res)

    def rb_pending(res):
        botmod.LAST_REBECCA.clear()
        mstore.pop_last_install(OWNER, kind="rebecca")
        botmod._remember_rebecca_install(OWNER, res)

    def last_hist(action, status=None):
        items = [
            h
            for h in mstore.history(200)
            if h.get("action") == action
            and (status is None or h.get("status") == status)
        ]
        return items[0] if items else None

    def pg_result(
        name="newpg",
        host="9.9.9.9",
        service_port=62060,
        api_port=62061,
        key=None,
        cert=CERT,
    ):
        return InstallResult(
            node_name=name,
            host=host,
            ssh_port=22,
            service_port=service_port,
            api_port=api_port,
            api_key=(str(uuid.uuid4()) if key is None else key),
            cert_pem=cert,
            cert_path=f"/var/lib/{name}/cert.pem",
            service_name=f"{name}.service",
            service_state="active",
            container=f"pg-{name}",
        )

    def rb_result(
        name="newrb",
        host="10.0.0.50",
        service_port=62050,
        api_port=62051,
        key=RB_PENDING_KEY,
        cert=CERT,
        source="manual",
    ):
        return RebeccaResult(
            node_name=name,
            host=host,
            ssh_port=22,
            service_port=service_port,
            api_port=api_port,
            channel="latest",
            version="v1.0.0",
            xray_version="25.1.1",
            cert_pem=cert,
            cert_path=f"/var/lib/{name}/cert.pem",
            service_name=f"{name}.service",
            service_state="active",
            reinstalled=False,
            cert_key_pem=key,
            cert_token="",
            cert_source=source,
            cert_panel_id=0,
        )

    PasarGuardPanel.wait_connected = fast_pg_wait
    RebeccaPanel.wait_connected = fast_rb_wait
    botmod.swap_rebecca_certificate = fake_swap
    botmod.restore_rebecca_certificate = fake_restore
    botmod.store = mstore
    botmod.LAST_INSTALL.clear()
    botmod.LAST_REBECCA.clear()
    botmod._RB_CERT_FETCHING.clear()
    botmod.SESSIONS.clear()

    try:
        # controlled mock-panel state
        STATE["nodes"].clear()
        STATE["node_meta"].clear()
        STATE["polls"].clear()
        STATE["updates"].clear()
        STATE["update_fail"] = None
        STATE["next_id"] = 1
        STATE["force_401_once"] = False
        STATE["cores_denied"] = False
        STATE["old_core_endpoint"] = False
        RB_STATE["nodes"].clear()
        RB_STATE["polls"].clear()
        RB_STATE["created_certs"].clear()
        RB_STATE["updates"].clear()
        RB_STATE["update_fail"] = None
        RB_STATE["pending"].clear()
        RB_STATE["pending_next_id"] = 1
        RB_STATE["next_id"] = 1
        RB_STATE["force_401_once"] = False
        RB_STATE["denied"] = False
        RB_STATE["cert_new_fail"] = False
        RB_STATE["cert_new_malformed"] = False

        pg_client = PasarGuardPanel(BASE, "admin", "s3cret", timeout=5)
        old_pg = await pg_client.create_node(
            name="oldpg",
            address="1.1.1.1",
            port=10001,
            api_port=10002,
            server_ca=CERT,
            api_key=str(uuid.uuid4()),
            core_config_id=2,
        )
        other_pg = await pg_client.create_node(
            name="otherpg",
            address="1.1.1.2",
            port=10101,
            api_port=10102,
            server_ca=CERT,
            api_key=str(uuid.uuid4()),
            core_config_id=1,
        )
        deleted_pg = await pg_client.create_node(
            name="deletedpg",
            address="1.1.1.3",
            port=10201,
            api_port=10202,
            server_ca=CERT,
            api_key=str(uuid.uuid4()),
            core_config_id=1,
        )
        STATE["nodes"][old_pg.id]["status"] = "connected"
        STATE["nodes"][other_pg.id]["status"] = "connected"
        STATE["nodes"][deleted_pg.id]["status"] = "deleted"

        rb_client = RebeccaPanel(BASE_RB, "admin", "rb-secret", timeout=5)
        old_rb = await rb_client.create_node(
            name="oldrb",
            address="2.2.2.2",
            port=20001,
            api_port=20002,
            certificate=CERT,
            certificate_key=RB_PENDING_KEY,
        )
        dup_rb = await rb_client.create_node(
            name="duprb",
            address="2.2.2.3",
            port=20003,
            api_port=20004,
            certificate=CERT,
            certificate_key=RB_PENDING_KEY,
        )
        nocert_rb = await rb_client.create_node(
            name="nocert",
            address="2.2.2.4",
            port=20005,
            api_port=20006,
            certificate=CERT,
            certificate_key=RB_PENDING_KEY,
        )
        RB_STATE["created_certs"].pop(nocert_rb.id, None)
        badcert_rb = await rb_client.create_node(
            name="badcert",
            address="2.2.2.6",
            port=20009,
            api_port=20010,
            certificate=CERT,
            certificate_key=RB_PENDING_KEY,
        )
        RB_STATE["created_certs"][badcert_rb.id] = (
            CERT,
            "-----BEGIN PRIVATE KEY-----\nRBTESTKEY\n-----END PRIVATE KEY-----\n",
        )
        deleted_rb = await rb_client.create_node(
            name="deletedrb",
            address="2.2.2.5",
            port=20007,
            api_port=20008,
            certificate=CERT,
            certificate_key=RB_PENDING_KEY,
        )
        RB_STATE["nodes"][old_rb.id]["status"] = "connected"
        RB_STATE["nodes"][dup_rb.id]["status"] = "connected"
        RB_STATE["nodes"][nocert_rb.id]["status"] = "connected"
        RB_STATE["nodes"][badcert_rb.id]["status"] = "connected"
        RB_STATE["nodes"][deleted_rb.id]["status"] = "deleted"
        old_rb_node_snapshot = dict(RB_STATE["nodes"][old_rb.id])
        old_rb_cert_snapshot = RB_STATE["created_certs"][old_rb.id]

        def reset_old_rb():
            RB_STATE["nodes"][old_rb.id] = dict(old_rb_node_snapshot)
            RB_STATE["polls"][old_rb.id] = 0
            RB_STATE["created_certs"][old_rb.id] = old_rb_cert_snapshot
            RB_STATE["update_fail"] = None

        mstore.add_server("10.0.0.50", 22, "ssh-password")

        # ---------------- previews expose the replace entry ----------------
        pg_pending(pg_result(name="previewpg"))
        call = FakeCall("pg:panel", OWNER)
        await botmod.cb_pg_panel(call, FakeState())
        msg = call.message.sent[-1]
        assert f"pg:replace:panel:{pid}" in kb_callbacks(msg.reply_markup)
        call = FakeCall(f"pg:panel:pick:{pid}", OWNER)
        await botmod.cb_pg_panel_pick(call, FakeState())
        msg = call.message.sent[-1]
        assert f"pg:replace:panel:{pid}" in kb_callbacks(msg.reply_markup)
        assert f"pg:panel:go:{pid}" in kb_callbacks(msg.reply_markup)

        rb_pending(rb_result(name="previewrb"))
        call = FakeCall("rb:panel", OWNER)
        await botmod.cb_rb_panel(call, FakeState())
        msg = call.message.sent[-1]
        assert f"rb:replace:panel:{rpid}" in kb_callbacks(msg.reply_markup)
        call = FakeCall(f"rb:panel:pick:{rpid}", OWNER)
        await botmod.cb_rb_panel_pick(call, FakeState())
        msg = call.message.sent[-1]
        assert f"rb:replace:panel:{rpid}" in kb_callbacks(msg.reply_markup)
        assert f"rb:panel:go:{rpid}" in kb_callbacks(msg.reply_markup)

        # ---------------- missing pending guards ----------------
        botmod.LAST_INSTALL.clear()
        mstore.pop_last_install(OWNER)
        for cb_data, handler in (
            (f"pg:replace:panel:{pid}", botmod.cb_pg_replace),
            (f"pg:replace:pick:{pid}:{old_pg.id}", botmod.cb_pg_replace_pick),
            (f"pg:replace:do:{pid}:{old_pg.id}", botmod.cb_pg_replace_do),
        ):
            call = FakeCall(cb_data, OWNER)
            await handler(call, FakeState())
            assert "نودی برای جایگزینی در پنل در حافظه نیست" in call.message.sent[-1].initial
        botmod.LAST_REBECCA.clear()
        mstore.pop_last_install(OWNER, kind="rebecca")
        for cb_data, handler in (
            (f"rb:replace:panel:{rpid}", botmod.cb_rb_replace),
            (f"rb:replace:pick:{rpid}:{old_rb.id}", botmod.cb_rb_replace_pick),
            (f"rb:replace:do:{rpid}:{old_rb.id}", botmod.cb_rb_replace_do),
        ):
            call = FakeCall(cb_data, OWNER)
            await handler(call, FakeState())
            assert "نودی برای جایگزینی در پنل Rebecca در حافظه نیست" in call.message.sent[-1].initial

        # ---------------- no configured panel guards ----------------
        empty_store = Store(tempfile.mkdtemp(prefix="pg-replace-empty-"), OWNER)
        botmod.store = empty_store
        try:
            pg_pending(pg_result(name="nopanel"))
            call = FakeCall("pg:replace", OWNER)
            await botmod.cb_pg_replace(call, FakeState())
            msg = call.message.sent[-1]
            assert "پنل PasarGuard تنظیم نشده است" in msg.initial
            cbs = kb_callbacks(msg.reply_markup)
            assert "panel:menu" in cbs and "panel:cancel" in cbs, cbs
            call = FakeCall("pg:replace", ADMIN, chat_id=OWNER)
            await botmod.cb_pg_replace(call, FakeState())
            msg = call.message.sent[-1]
            assert "روی ربات تنظیم نشده است" in msg.initial
            assert "مالک ربات" in msg.initial and msg.reply_markup is None

            rb_pending(rb_result(name="nopanelrb"))
            call = FakeCall("rb:replace", OWNER)
            await botmod.cb_rb_replace(call, FakeState())
            msg = call.message.sent[-1]
            assert "پنل Rebecca تنظیم نشده است" in msg.initial
            cbs = kb_callbacks(msg.reply_markup)
            assert "rbpanel:menu" in cbs and "rbpanel:cancel" in cbs, cbs
            call = FakeCall("rb:replace", ADMIN, chat_id=OWNER)
            await botmod.cb_rb_replace(call, FakeState())
            msg = call.message.sent[-1]
            assert "روی ربات تنظیم نشده است" in msg.initial
            assert "مالک ربات" in msg.initial and msg.reply_markup is None
        finally:
            botmod.store = mstore

        # ---------------- PasarGuard picker / list / refresh / filters ----------------
        pg_pending(pg_result(name="newpg"))
        call = FakeCall("pg:replace:panel:999", OWNER)
        await botmod.cb_pg_replace(call, FakeState())
        msg = call.message.sent[-1]
        assert "پنل انتخاب‌شده پیدا نشد یا تنظیماتش کامل نیست" in msg.initial
        cbs = kb_callbacks(msg.reply_markup)
        assert f"pg:replace:panel:{pid}" in cbs and "panel:menu" in cbs, cbs

        state = FakeState()
        state.state = "leftover"
        call = FakeCall(f"pg:replace:panel:{pid}", OWNER)
        await botmod.cb_pg_replace(call, state)
        assert state.state is None
        status = call.message.sent[-1]
        text, kb = status.edits[-1]
        assert "جایگزینی نود در پنل PasarGuard" in text and "newpg" in text, text
        for needle in (pg_panel["name"], pg_panel["url"]):
            assert needle in text, (needle, text)
        cbs = kb_callbacks(kb)
        assert f"pg:replace:pick:{pid}:{old_pg.id}" in cbs, cbs
        assert f"pg:replace:pick:{pid}:{other_pg.id}" in cbs, cbs
        assert f"pg:replace:pick:{pid}:{deleted_pg.id}" not in cbs, cbs
        assert f"pg:replace:panel:{pid}" in cbs and "pg:panel" in cbs and "panel:cancel" in cbs
        labels = [b.text for row in kb.inline_keyboard for b in row]
        assert any("oldpg" in label and f"#{old_pg.id}" in label for label in labels), labels

        # list error with wrong credentials
        mstore.update_panel("pasarguard", pid, password="wrong")
        try:
            call = FakeCall(f"pg:replace:panel:{pid}", OWNER)
            await botmod.cb_pg_replace(call, FakeState())
            text, kb = call.message.sent[-1].edits[-1]
            assert "دریافت لیست نودها ناموفق بود" in text, text
            assert "Incorrect username or password" in text, text
            cbs = kb_callbacks(kb)
            assert f"pg:replace:panel:{pid}" in cbs and "panel:menu" in cbs and "panel:cancel" in cbs
        finally:
            mstore.update_panel("pasarguard", pid, password="s3cret")

        # all nodes deleted -> empty list guidance
        pg_statuses = {nid: node["status"] for nid, node in STATE["nodes"].items()}
        for node in STATE["nodes"].values():
            node["status"] = "deleted"
        try:
            call = FakeCall(f"pg:replace:panel:{pid}", OWNER)
            await botmod.cb_pg_replace(call, FakeState())
            text, kb = call.message.sent[-1].edits[-1]
            assert "هیچ نودی برای جایگزینی وجود ندارد" in text, text
            cbs = kb_callbacks(kb)
            assert f"pg:replace:panel:{pid}" in cbs and "pg:panel" in cbs and "panel:cancel" in cbs
        finally:
            for nid, status_value in pg_statuses.items():
                STATE["nodes"][nid]["status"] = status_value

        # ---------------- PasarGuard pick / confirm / guards ----------------
        pg_res = pg_result(name="newpg")
        pg_pending(pg_res)
        call = FakeCall(f"pg:replace:pick:999:{old_pg.id}", OWNER)
        await botmod.cb_pg_replace_pick(call, FakeState())
        text, kb = call.message.edits[-1]
        assert "پنل انتخاب‌شده پیدا نشد یا تنظیماتش کامل نیست" in text
        assert f"pg:replace:panel:{pid}" in kb_callbacks(kb)

        call = FakeCall(f"pg:replace:pick:{pid}:9999", OWNER)
        await botmod.cb_pg_replace_pick(call, FakeState())
        text, kb = call.message.edits[-1]
        assert "نود انتخاب‌شده در پنل PasarGuard پیدا نشد" in text, text
        cbs = kb_callbacks(kb)
        assert f"pg:replace:panel:{pid}" in cbs and "panel:cancel" in cbs

        call = FakeCall(f"pg:replace:pick:{pid}:{old_pg.id}", OWNER)
        state = FakeState()
        state.state = "leftover"
        await botmod.cb_pg_replace_pick(call, state)
        assert state.state is None
        text, kb = call.message.edits[-1]
        assert "تأیید جایگزینی نود در پنل PasarGuard" in text, text
        for needle in (
            "oldpg",
            "1.1.1.1",
            "10001",
            "10002",
            "newpg",
            "9.9.9.9",
            "62060",
            "62061",
            "connected",
            pg_panel["name"],
            pg_panel["url"],
        ):
            assert needle in text, (needle, text)
        cbs = kb_callbacks(kb)
        assert f"pg:replace:do:{pid}:{old_pg.id}" in cbs, cbs
        assert f"pg:replace:panel:{pid}" in cbs and "panel:cancel" in cbs
        assert pg_res.api_key not in text and CERT not in text and "PRIVATE KEY" not in text

        # do guards: invalid panel, busy lock
        updates_before = len(STATE["updates"])
        call = FakeCall(f"pg:replace:do:999:{old_pg.id}", OWNER)
        await botmod.cb_pg_replace_do(call, FakeState())
        text, kb = call.message.edits[-1]
        assert "پنل انتخاب‌شده پیدا نشد یا تنظیماتش کامل نیست" in text
        assert f"pg:replace:panel:{pid}" in kb_callbacks(kb)
        assert len(STATE["updates"]) == updates_before

        async with botmod.install_lock:
            call = FakeCall(f"pg:replace:do:{pid}:{old_pg.id}", OWNER)
            await botmod.cb_pg_replace_do(call, FakeState())
        assert "یک عملیات دیگر در حال اجراست" in call.message.sent[-1].initial
        assert len(STATE["updates"]) == updates_before and OWNER in botmod.LAST_INSTALL

        # missing target node at confirm time
        call = FakeCall(f"pg:replace:do:{pid}:9999", OWNER)
        await botmod.cb_pg_replace_do(call, FakeState())
        text, kb = call.message.edits[-1]
        assert "جایگزینی نود در پنل ناموفق بود" in text and "پیدا نشد" in text, text
        assert len(STATE["updates"]) == updates_before
        assert OWNER in botmod.LAST_INSTALL

        # success: in-place update, core preserved, pending cleared, history safe
        pg_pending(pg_res)
        botmod.LAST_REBECCA.clear()
        mstore.pop_last_install(OWNER, kind="rebecca")
        updates_before = len(STATE["updates"])
        state = FakeState()
        state.state = "leftover"
        call = FakeCall(f"pg:replace:do:{pid}:{old_pg.id}", OWNER)
        await botmod.cb_pg_replace_do(call, state)
        assert state.state is None
        assert len(STATE["updates"]) == updates_before + 1
        req = STATE["updates"][-1]
        assert req["node_id"] == old_pg.id
        assert req["payload"] == {
            "name": "newpg",
            "address": "9.9.9.9",
            "port": 62060,
            "api_port": 62061,
            "server_ca": CERT,
            "api_key": pg_res.api_key,
            "connection_type": "grpc",
        }, req
        node_now = STATE["nodes"][old_pg.id]
        assert node_now["id"] == old_pg.id and node_now["name"] == "newpg", node_now
        assert node_now["address"] == "9.9.9.9" and node_now["port"] == 62060
        assert node_now["api_port"] == 62061 and node_now["core_config_id"] == 2, node_now
        assert node_now["status"] == "connected", node_now
        assert STATE["node_meta"][old_pg.id] == {
            "server_ca": CERT,
            "api_key": pg_res.api_key,
            "connection_type": "grpc",
        }
        text, kb = call.message.edits[-1]
        assert "نود در پنل PasarGuard جایگزین شد" in text, text
        for needle in (
            f"Node ID      : {old_pg.id}",
            "Node Name    : newpg",
            "Old Name     : oldpg",
            "Address      : 9.9.9.9",
            "Service Port : 62060",
            "API Port     : 62061",
            "Protocol     : grpc",
            pg_panel["name"],
            "Status       : connected 🟢",
            "نود به پنل وصل شد و آماده استفاده است.",
        ):
            assert needle in text, (needle, text)
        assert pg_res.api_key not in text and CERT not in text and "PRIVATE KEY" not in text
        assert kb_callbacks(kb) == ["menu:main"], kb_callbacks(kb)
        assert OWNER not in botmod.LAST_INSTALL and mstore.last_installs() == {}
        hist = last_hist("panel-replace", "ok")
        assert hist is not None, mstore.history(10)
        assert hist["panel_node_id"] == old_pg.id and hist["replaced_node_id"] == old_pg.id
        assert hist["replaced_node_name"] == "oldpg" and hist["node_name"] == "newpg"
        assert hist["previous_address"] == "1.1.1.1", hist
        assert hist["previous_port"] == 10001 and hist["previous_api_port"] == 10002
        assert hist["panel_id"] == pid and hist["panel_name"] == pg_panel["name"]
        dump = json.dumps(hist, ensure_ascii=False)
        assert pg_res.api_key not in dump and CERT not in dump and "PRIVATE KEY" not in dump

        # missing certificate or API key guard (never calls the panel)
        for extra in ({"cert": ""}, {"key": ""}):
            bad_res = pg_result(name="nopgcred", **extra)
            pg_pending(bad_res)
            updates_before = len(STATE["updates"])
            call = FakeCall(f"pg:replace:do:{pid}:{old_pg.id}", OWNER)
            await botmod.cb_pg_replace_do(call, FakeState())
            assert len(STATE["updates"]) == updates_before
            text, kb = call.message.edits[-1]
            assert "جایگزینی نود در پنل ناموفق بود" in text, text
            assert "گواهی یا API Key نود جدید در دسترس نیست" in text, text
            cbs = kb_callbacks(kb)
            assert f"pg:replace:do:{pid}:{old_pg.id}" in cbs, cbs
            assert f"pg:replace:panel:{pid}" in cbs and "panel:menu" in cbs
            assert OWNER in botmod.LAST_INSTALL
            assert OWNER in mstore.last_installs()
            hist = last_hist("panel-replace", "failed")
            assert hist is not None and hist["node_name"] == "nopgcred"
            assert "گواهی یا API Key" in hist["error"]
            if bad_res.api_key:
                assert bad_res.api_key not in text

        # duplicate name -> 409 failure, no partial mutation, retry button
        dup_res = pg_result(name="otherpg")
        pg_pending(dup_res)
        old_pg_name_now = STATE["nodes"][old_pg.id]["name"]
        updates_before = len(STATE["updates"])
        call = FakeCall(f"pg:replace:do:{pid}:{old_pg.id}", OWNER)
        await botmod.cb_pg_replace_do(call, FakeState())
        assert len(STATE["updates"]) == updates_before + 1
        text, kb = call.message.edits[-1]
        assert "نودی با نام «otherpg» از قبل در پنل وجود دارد" in text, text
        assert "already exists" in text
        assert STATE["nodes"][old_pg.id]["name"] == "newpg"
        assert OWNER in botmod.LAST_INSTALL
        cbs = kb_callbacks(kb)
        assert f"pg:replace:do:{pid}:{old_pg.id}" in cbs, cbs
        assert f"pg:replace:panel:{pid}" in cbs
        hist = last_hist("panel-replace", "failed")
        assert hist is not None and hist["replaced_node_name"] == old_pg_name_now, hist
        assert hist["node_name"] == "otherpg" and hist["replaced_node_id"] == old_pg.id, hist
        assert "از قبل" in hist["error"]
        dump = json.dumps(hist, ensure_ascii=False)
        assert dup_res.api_key not in text and dup_res.api_key not in dump

        # disabled status is preserved (no reconnect, no wait)
        STATE["nodes"][old_pg.id]["status"] = "disabled"
        dis_res = pg_result(
            name="newpg-disabled", host="9.9.9.10", service_port=62070, api_port=62071
        )
        pg_pending(dis_res)
        updates_before = len(STATE["updates"])
        call = FakeCall(f"pg:replace:do:{pid}:{old_pg.id}", OWNER)
        await botmod.cb_pg_replace_do(call, FakeState())
        assert len(STATE["updates"]) == updates_before + 1
        text, kb = call.message.edits[-1]
        assert "Status       : disabled ⚪️" in text, text
        assert "وضعیت این نود در پنل غیرفعال یا محدود است و حفظ شده است" in text, text
        node_now = STATE["nodes"][old_pg.id]
        assert node_now["status"] == "disabled", node_now
        assert node_now["name"] == "newpg-disabled" and node_now["core_config_id"] == 2
        hist = last_hist("panel-replace", "ok")
        assert hist["node_status"] == "disabled" and hist["panel_node_id"] == old_pg.id
        assert OWNER not in botmod.LAST_INSTALL

        # ---------------- Rebecca picker / list / refresh / filters ----------------
        rb_pending(rb_result(name="newrb"))
        call = FakeCall("rb:replace:panel:999", OWNER)
        await botmod.cb_rb_replace(call, FakeState())
        msg = call.message.sent[-1]
        assert "پنل Rebecca انتخاب‌شده پیدا نشد یا تنظیماتش کامل نیست" in msg.initial
        cbs = kb_callbacks(msg.reply_markup)
        assert f"rb:replace:panel:{rpid}" in cbs and "rbpanel:menu" in cbs, cbs

        state = FakeState()
        state.state = "leftover"
        call = FakeCall(f"rb:replace:panel:{rpid}", OWNER)
        await botmod.cb_rb_replace(call, state)
        assert state.state is None
        text, kb = call.message.sent[-1].edits[-1]
        assert "جایگزینی نود در پنل Rebecca" in text and "newrb" in text, text
        for needle in (
            rb_panel["name"],
            rb_panel["url"],
            "گواهی و کلید خصوصی نود قدیمی",
        ):
            assert needle in text, (needle, text)
        cbs = kb_callbacks(kb)
        assert f"rb:replace:pick:{rpid}:{old_rb.id}" in cbs, cbs
        assert f"rb:replace:pick:{rpid}:{dup_rb.id}" in cbs, cbs
        assert f"rb:replace:pick:{rpid}:{nocert_rb.id}" in cbs, cbs
        assert f"rb:replace:pick:{rpid}:{deleted_rb.id}" not in cbs, cbs
        assert f"rb:replace:panel:{rpid}" in cbs and "rb:panel" in cbs and "rbpanel:cancel" in cbs
        buttons = [(b.text, b.callback_data) for row in kb.inline_keyboard for b in row]
        assert any(
            "oldrb" in label and cb == f"rb:replace:pick:{rpid}:{old_rb.id}"
            for label, cb in buttons
        ), buttons
        nocert_label = next(
            label for label, cb in buttons if cb == f"rb:replace:pick:{rpid}:{nocert_rb.id}"
        )
        assert nocert_label.startswith("⚠️ "), nocert_label

        # list error with wrong credentials
        mstore.update_panel("rebecca", rpid, password="wrong")
        try:
            call = FakeCall(f"rb:replace:panel:{rpid}", OWNER)
            await botmod.cb_rb_replace(call, FakeState())
            text, kb = call.message.sent[-1].edits[-1]
            assert "دریافت لیست نودها ناموفق بود" in text, text
            assert "Incorrect username or password" in text, text
            cbs = kb_callbacks(kb)
            assert (
                f"rb:replace:panel:{rpid}" in cbs
                and "rbpanel:menu" in cbs
                and "rbpanel:cancel" in cbs
            ), cbs
        finally:
            mstore.update_panel("rebecca", rpid, password="rb-secret")

        # all nodes deleted -> empty list guidance
        rb_statuses = {nid: node["status"] for nid, node in RB_STATE["nodes"].items()}
        for node in RB_STATE["nodes"].values():
            node["status"] = "deleted"
        try:
            call = FakeCall(f"rb:replace:panel:{rpid}", OWNER)
            await botmod.cb_rb_replace(call, FakeState())
            text, kb = call.message.sent[-1].edits[-1]
            assert "در این پنل Rebecca هیچ نودی برای جایگزینی وجود ندارد" in text, text
            cbs = kb_callbacks(kb)
            assert f"rb:replace:panel:{rpid}" in cbs and "rb:panel" in cbs and "rbpanel:cancel" in cbs
        finally:
            for nid, status_value in rb_statuses.items():
                RB_STATE["nodes"][nid]["status"] = status_value

        # ---------------- Rebecca pick / confirm / guards ----------------
        rb_res = rb_result(name="newrb")
        rb_pending(rb_res)
        call = FakeCall(f"rb:replace:pick:999:{old_rb.id}", OWNER)
        await botmod.cb_rb_replace_pick(call, FakeState())
        text, kb = call.message.edits[-1]
        assert "پنل Rebecca انتخاب‌شده پیدا نشد یا تنظیماتش کامل نیست" in text, text
        assert f"rb:replace:panel:{rpid}" in kb_callbacks(kb)

        call = FakeCall(f"rb:replace:pick:{rpid}:9999", OWNER)
        await botmod.cb_rb_replace_pick(call, FakeState())
        text, kb = call.message.edits[-1]
        assert "نود انتخاب‌شده در پنل Rebecca پیدا نشد" in text, text
        cbs = kb_callbacks(kb)
        assert f"rb:replace:panel:{rpid}" in cbs and "rbpanel:cancel" in cbs

        call = FakeCall(f"rb:replace:pick:{rpid}:{nocert_rb.id}", OWNER)
        await botmod.cb_rb_replace_pick(call, FakeState())
        text, kb = call.message.edits[-1]
        assert "گواهی یا کلید خصوصی این نود را برنگرداند" in text, text
        assert "جایگزینی بدون این گواهی ممکن نیست" in text
        cbs = kb_callbacks(kb)
        assert f"rb:replace:panel:{rpid}" in cbs and "rbpanel:cancel" in cbs
        assert not any(cb.startswith("rb:replace:do:") for cb in cbs), cbs

        call = FakeCall(f"rb:replace:pick:{rpid}:{old_rb.id}", OWNER)
        state = FakeState()
        state.state = "leftover"
        await botmod.cb_rb_replace_pick(call, state)
        assert state.state is None
        text, kb = call.message.edits[-1]
        assert "تأیید جایگزینی نود در پنل Rebecca" in text, text
        for needle in (
            "oldrb",
            "2.2.2.2",
            "20001",
            "20002",
            "newrb",
            "10.0.0.50",
            "62050",
            "62051",
            "connected",
            rb_panel["name"],
            rb_panel["url"],
        ):
            assert needle in text, (needle, text)
        cbs = kb_callbacks(kb)
        assert f"rb:replace:do:{rpid}:{old_rb.id}" in cbs, cbs
        assert f"rb:replace:panel:{rpid}" in cbs and "rbpanel:cancel" in cbs
        assert RB_PENDING_KEY not in text and CERT not in text and "PRIVATE KEY" not in text
        assert RB_STATE["nodes"][old_rb.id]["name"] == "oldrb"

        # pick list failure (wrong password) is surfaced with retry
        mstore.update_panel("rebecca", rpid, password="wrong")
        try:
            call = FakeCall(f"rb:replace:pick:{rpid}:{old_rb.id}", OWNER)
            await botmod.cb_rb_replace_pick(call, FakeState())
            text, kb = call.message.edits[-1]
            assert "دریافت اطلاعات نود ناموفق بود" in text, text
            assert "Incorrect username or password" in text, text
            cbs = kb_callbacks(kb)
            assert f"rb:replace:panel:{rpid}" in cbs and "rbpanel:menu" in cbs
        finally:
            mstore.update_panel("rebecca", rpid, password="rb-secret")

        # do guards: invalid panel, busy lock
        updates_before = len(RB_STATE["updates"])
        call = FakeCall(f"rb:replace:do:999:{old_rb.id}", OWNER)
        await botmod.cb_rb_replace_do(call, FakeState())
        text, kb = call.message.edits[-1]
        assert "پنل Rebecca انتخاب‌شده پیدا نشد یا تنظیماتش کامل نیست" in text, text
        assert f"rb:replace:panel:{rpid}" in kb_callbacks(kb)
        assert len(RB_STATE["updates"]) == updates_before

        async with botmod.install_lock:
            call = FakeCall(f"rb:replace:do:{rpid}:{old_rb.id}", OWNER)
            await botmod.cb_rb_replace_do(call, FakeState())
        assert "یک عملیات دیگر در حال اجراست" in call.message.sent[-1].initial
        assert len(RB_STATE["updates"]) == updates_before
        assert OWNER in botmod.LAST_REBECCA

        # missing missing old node / missing old cert / invalid PEM pair
        rb_pending(rb_result(name="newrb"))
        call = FakeCall(f"rb:replace:do:{rpid}:9999", OWNER)
        await botmod.cb_rb_replace_do(call, FakeState())
        text, kb = call.message.edits[-1]
        assert "جایگزینی نود در پنل Rebecca ناموفق بود" in text, text
        assert "نود انتخاب‌شده در پنل Rebecca پیدا نشد" in text, text
        assert len(RB_STATE["updates"]) == updates_before
        assert OWNER in botmod.LAST_REBECCA
        hist = last_hist("rebecca-panel-replace", "failed")
        assert hist is not None and "پیدا نشد" in hist["error"]

        call = FakeCall(f"rb:replace:do:{rpid}:{nocert_rb.id}", OWNER)
        await botmod.cb_rb_replace_do(call, FakeState())
        text, kb = call.message.edits[-1]
        assert "جایگزینی نود در پنل Rebecca ناموفق بود" in text, text
        assert "گواهی یا کلید خصوصی نود قدیمی را برنگرداند" in text, text
        assert len(RB_STATE["updates"]) == updates_before
        hist = last_hist("rebecca-panel-replace", "failed")
        assert hist is not None and hist["replaced_node_name"] == "nocert"
        assert OWNER in botmod.LAST_REBECCA

        call = FakeCall(f"rb:replace:do:{rpid}:{badcert_rb.id}", OWNER)
        await botmod.cb_rb_replace_do(call, FakeState())
        text, kb = call.message.edits[-1]
        assert "جایگزینی نود در پنل Rebecca ناموفق بود" in text, text
        assert "گواهی/کلید نود قدیمی قابل استفاده نیست" in text, text
        assert len(RB_STATE["updates"]) == updates_before
        assert OWNER in botmod.LAST_REBECCA
        hist = last_hist("rebecca-panel-replace", "failed")
        assert hist is not None and "قابل استفاده نیست" in hist["error"]

        # missing SSH password -> failed history, no swap, no panel call
        swap_calls.clear()
        restore_calls.clear()
        swap_mode["error"] = None
        restore_mode["error"] = None
        rb_pending(rb_result(name="newrb-nopass", host="10.0.0.51"))
        call = FakeCall(f"rb:replace:do:{rpid}:{old_rb.id}", OWNER)
        await botmod.cb_rb_replace_do(call, FakeState())
        text, kb = call.message.edits[-1]
        assert "جایگزینی نود در پنل Rebecca ناموفق بود" in text, text
        assert "رمز SSH سرور نود جدید در دسترس نیست" in text, text
        cbs = kb_callbacks(kb)
        assert f"rb:replace:do:{rpid}:{old_rb.id}" in cbs, cbs
        assert f"rb:replace:panel:{rpid}" in cbs and "rbpanel:menu" in cbs and "rbpanel:cancel" in cbs
        assert not swap_calls and not restore_calls
        assert len(RB_STATE["updates"]) == updates_before
        assert OWNER in botmod.LAST_REBECCA and OWNER in mstore.last_installs("rebecca")
        hist = last_hist("rebecca-panel-replace", "failed")
        assert hist is not None and "رمز SSH" in hist["error"]
        assert hist["node_name"] == "newrb-nopass"

        # swap failure -> no panel update, failed history, retry button
        reset_old_rb()
        swap_calls.clear()
        restore_calls.clear()
        swap_mode["error"] = RebeccaError("انتقال گواهی: خطای تست")
        rb_pending(rb_result(name="newrb"))
        call = FakeCall(f"rb:replace:do:{rpid}:{old_rb.id}", OWNER)
        await botmod.cb_rb_replace_do(call, FakeState())
        text, kb = call.message.edits[-1]
        assert "جایگزینی نود در پنل Rebecca ناموفق بود" in text, text
        assert "انتقال گواهی: خطای تست" in text, text
        assert len(swap_calls) == 1 and not restore_calls
        assert len(RB_STATE["updates"]) == updates_before
        assert OWNER in botmod.LAST_REBECCA
        cbs = kb_callbacks(kb)
        assert f"rb:replace:do:{rpid}:{old_rb.id}" in cbs, cbs
        hist = last_hist("rebecca-panel-replace", "failed")
        assert hist is not None and "انتقال گواهی: خطای تست" in hist["error"]
        assert hist["replaced_node_name"] == "oldrb"
        swap_mode["error"] = None

        # success: old cert/key swapped onto new server, then in-place PUT
        reset_old_rb()
        swap_calls.clear()
        restore_calls.clear()
        swap_mode["error"] = None
        restore_mode["error"] = None
        rb_res = rb_result(name="newrb")
        rb_pending(rb_res)
        updates_before = len(RB_STATE["updates"])
        state = FakeState()
        state.state = "leftover"
        call = FakeCall(f"rb:replace:do:{rpid}:{old_rb.id}", OWNER)
        await botmod.cb_rb_replace_do(call, state)
        assert state.state is None
        assert len(swap_calls) == 1 and not restore_calls, (len(swap_calls), len(restore_calls))
        target, sent_cert, sent_key = swap_calls[0]
        assert isinstance(target, RebeccaTarget)
        assert target.node_name == "newrb" and target.host == "10.0.0.50", target
        assert target.ssh_port == 22 and target.password == "ssh-password", target
        assert target.channel == "latest" and target.service_port == 62050, target
        assert target.api_port == 62051, target
        assert sent_cert == CERT, sent_cert[:80]
        assert sent_key == RB_PENDING_KEY, sent_key[:80]
        assert len(RB_STATE["updates"]) == updates_before + 1
        req = RB_STATE["updates"][-1]
        assert req["node_id"] == old_rb.id, req
        assert req["payload"] == {
            "name": "newrb",
            "address": "10.0.0.50",
            "port": 62050,
            "control_port": 62050,
            "api_port": 62051,
        }, req
        for forbidden in ("certificate", "certificate_key"):
            assert forbidden not in req["payload"], req
        node_now = RB_STATE["nodes"][old_rb.id]
        assert node_now["id"] == old_rb.id and node_now["name"] == "newrb", node_now
        assert node_now["address"] == "10.0.0.50", node_now
        assert node_now["port"] == 62050 and node_now["control_port"] == 62050
        assert node_now["api_port"] == 62051 and node_now["status"] == "connected", node_now
        assert RB_STATE["created_certs"][old_rb.id] == (CERT, RB_PENDING_KEY)
        text, kb = call.message.edits[-1]
        assert "نود در پنل Rebecca جایگزین شد" in text, text
        for needle in (
            f"Node ID      : {old_rb.id}",
            "Node Name    : newrb",
            "Old Name     : oldrb",
            "Address      : 10.0.0.50",
            "Control Port : 62050",
            "API Port     : 62051",
            rb_panel["name"],
            "Status       : connected 🟢",
            "نود به پنل وصل شد و آماده استفاده است.",
        ):
            assert needle in text, (needle, text)
        assert RB_PENDING_KEY not in text and "PRIVATE KEY" not in text
        assert CERT not in text and "ssh-password" not in text and "rb-secret" not in text
        assert kb_callbacks(kb) == ["menu:main"], kb_callbacks(kb)
        assert OWNER not in botmod.LAST_REBECCA
        assert mstore.last_installs("rebecca") == {}
        hist = last_hist("rebecca-panel-replace", "ok")
        assert hist is not None, mstore.history(10)
        assert hist["panel_node_id"] == old_rb.id and hist["replaced_node_id"] == old_rb.id
        assert hist["replaced_node_name"] == "oldrb" and hist["node_name"] == "newrb"
        assert hist["previous_address"] == "2.2.2.2", hist
        assert hist["previous_port"] == 20001 and hist["previous_api_port"] == 20002
        assert hist["panel_id"] == rpid and hist["panel_name"] == rb_panel["name"]
        assert "cert_restored" not in hist
        dump = json.dumps(hist, ensure_ascii=False)
        for secret in (RB_PENDING_KEY, "PRIVATE KEY", "ssh-password", "rb-secret", CERT):
            assert secret not in dump, secret

        # definitive 409 panel error -> old new-server cert restored
        reset_old_rb()
        swap_calls.clear()
        restore_calls.clear()
        swap_mode["error"] = None
        restore_mode["error"] = None
        rb_pending(rb_result(name="duprb"))
        updates_before = len(RB_STATE["updates"])
        call = FakeCall(f"rb:replace:do:{rpid}:{old_rb.id}", OWNER)
        await botmod.cb_rb_replace_do(call, FakeState())
        text, kb = call.message.edits[-1]
        assert "نودی با نام «duprb» از قبل در پنل Rebecca وجود دارد" in text, text
        assert "already exists" in text, text
        assert len(swap_calls) == 1 and len(restore_calls) == 1, (len(swap_calls), len(restore_calls))
        assert restore_calls[0][0] is swap_calls[0][0]
        assert len(RB_STATE["updates"]) == updates_before + 1
        assert RB_STATE["nodes"][old_rb.id]["name"] == "oldrb"
        assert OWNER in botmod.LAST_REBECCA
        cbs = kb_callbacks(kb)
        assert f"rb:replace:do:{rpid}:{old_rb.id}" in cbs, cbs
        assert f"rb:replace:panel:{rpid}" in cbs
        hist = last_hist("rebecca-panel-replace", "failed")
        assert hist is not None and hist.get("cert_restored") is True, hist
        assert "از قبل در پنل Rebecca وجود دارد" in hist["error"]
        assert RB_PENDING_KEY not in text and "ssh-password" not in text

        # rollback failure is reported in message + history
        reset_old_rb()
        swap_calls.clear()
        restore_calls.clear()
        swap_mode["error"] = None
        restore_mode["error"] = RebeccaError("بازگردانی تست شکست خورد")
        rb_pending(rb_result(name="duprb"))
        call = FakeCall(f"rb:replace:do:{rpid}:{old_rb.id}", OWNER)
        await botmod.cb_rb_replace_do(call, FakeState())
        text, kb = call.message.edits[-1]
        assert "بازگردانی گواهی قبلی سرور جدید ناموفق بود" in text, text
        assert "بازگردانی تست شکست خورد" in text, text
        assert len(swap_calls) == 1 and len(restore_calls) == 1
        hist = last_hist("rebecca-panel-replace", "failed")
        assert hist is not None and hist.get("cert_restored") is False, hist
        assert "بازگردانی گواهی قبلی سرور جدید ناموفق بود" in hist["error"]
        assert OWNER in botmod.LAST_REBECCA
        restore_mode["error"] = None

        # ambiguous update outcome (status=None) leaves the cert untouched
        reset_old_rb()
        swap_calls.clear()
        restore_calls.clear()
        swap_mode["error"] = None
        restore_mode["error"] = None
        rb_pending(rb_result(name="newrb-ambig"))

        class AmbiguousUpdateClient:
            def __init__(self, inner):
                self._inner = inner

            async def list_nodes(self):
                return await self._inner.list_nodes()

            async def update_node(self, *args, **kwargs):
                raise PanelError("شبیه‌سازی قطعی شبکه در به‌روزرسانی", status=None)

        botmod._rebecca_panel_client_for = lambda panel: AmbiguousUpdateClient(
            RebeccaPanel(panel["url"], panel["username"], panel["password"])
        )
        try:
            call = FakeCall(f"rb:replace:do:{rpid}:{old_rb.id}", OWNER)
            await botmod.cb_rb_replace_do(call, FakeState())
        finally:
            botmod._rebecca_panel_client_for = orig_rb_client_for
        text, kb = call.message.edits[-1]
        assert "نتیجه درخواست به‌روزرسانی پنل نامشخص است" in text, text
        assert "گواهی فعلی سرور جدید تغییر داده نشد" in text, text
        assert "شبیه‌سازی قطعی شبکه در به‌روزرسانی" in text
        assert len(swap_calls) == 1 and not restore_calls
        assert OWNER in botmod.LAST_REBECCA
        cbs = kb_callbacks(kb)
        assert f"rb:replace:do:{rpid}:{old_rb.id}" in cbs, cbs
        hist = last_hist("rebecca-panel-replace", "failed")
        assert hist is not None and "cert_restored" in hist and hist["cert_restored"] is None
        assert "نتیجه درخواست به‌روزرسانی پنل نامشخص است" in hist["error"]
        assert RB_PENDING_KEY not in text

        # disabled status is preserved and skips connectivity polling
        reset_old_rb()
        RB_STATE["nodes"][old_rb.id]["status"] = "disabled"
        RB_STATE["nodes"][old_rb.id]["message"] = ""
        swap_calls.clear()
        restore_calls.clear()
        swap_mode["error"] = None
        restore_mode["error"] = None
        rb_pending(rb_result(name="newrb-disabled"))
        updates_before = len(RB_STATE["updates"])
        call = FakeCall(f"rb:replace:do:{rpid}:{old_rb.id}", OWNER)
        await botmod.cb_rb_replace_do(call, FakeState())
        assert len(swap_calls) == 1 and not restore_calls
        assert len(RB_STATE["updates"]) == updates_before + 1
        text, kb = call.message.edits[-1]
        assert "Status       : disabled ⚪️" in text, text
        assert "وضعیت این نود در پنل غیرفعال یا محدود است و حفظ شده است" in text, text
        node_now = RB_STATE["nodes"][old_rb.id]
        assert node_now["status"] == "disabled" and node_now["name"] == "newrb-disabled", node_now
        assert node_now["id"] == old_rb.id and node_now["address"] == "10.0.0.50"
        hist = last_hist("rebecca-panel-replace", "ok")
        assert hist is not None and hist["node_status"] == "disabled"
        assert hist["panel_node_id"] == old_rb.id
        assert OWNER not in botmod.LAST_REBECCA and mstore.last_installs("rebecca") == {}
    finally:
        botmod.store = saved_store
        botmod.LAST_INSTALL.clear()
        botmod.LAST_INSTALL.update(saved_last_install)
        botmod.LAST_REBECCA.clear()
        botmod.LAST_REBECCA.update(saved_last_rebecca)
        botmod._RB_CERT_FETCHING.clear()
        botmod._RB_CERT_FETCHING.update(saved_fetching)
        botmod.SESSIONS.clear()
        botmod.SESSIONS.update(saved_sessions)
        PasarGuardPanel.wait_connected = saved_pg_wait
        RebeccaPanel.wait_connected = saved_rb_wait
        botmod.swap_rebecca_certificate = orig_swap
        botmod.restore_rebecca_certificate = orig_restore
        botmod._rebecca_panel_client_for = orig_rb_client_for
        STATE.clear()
        STATE.update(saved_pg_state)
        RB_STATE.clear()
        RB_STATE.update(saved_rb_state)
    print("PANEL_REPLACE_OK")


def test_backup_archive_and_restore():
    root, data = _make_project(1, include_env=True, include_history=True)
    out = tempfile.mkdtemp(prefix="pg-bk-out-")
    info = create_backup(root, data, backup_dir=out, now=1760000000)
    assert info.filename.startswith("auto-node-backup-") and info.filename.endswith(".zip")
    assert info.filename == "auto-node-backup-20251009-085320.zip", info.filename
    assert os.path.dirname(info.path) == os.path.abspath(out)
    assert stat.S_IMODE(os.stat(info.path).st_mode) == 0o600
    raw = open(info.path, "rb").read()
    assert info.size == len(raw) and info.sha256 == hashlib.sha256(raw).hexdigest()
    assert info.created_at == 1760000000 and info.has_env is True
    assert info.file_count == 14 + 6, info.file_count  # 14 root files + 6 data files

    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        names = set(zf.namelist())
        manifest = json.loads(zf.read("manifest.json"))
        base_files = {name: zf.read(name) for name in names if name != "manifest.json"}
        expected_root = {
            ".env", ".env.example", ".gitignore", "README.md", "backup.py",
            "bot.py", "monitor.py", "panel.py", "auto-node.service",
            "rebecca_panel.py", "requirements.txt", "setup-vps.sh",
            "ssh_runner.py", "storage.py",
        }
        assert set(base_files) == expected_root | {f"data/{n}" for n in backupmod.DATA_FILES}, set(base_files)
        for name, content in base_files.items():
            assert manifest["files"][name]["size"] == len(content), name
            assert manifest["files"][name]["sha256"] == hashlib.sha256(content).hexdigest(), name
        for forbidden in (
            "bot.py.bak", "data/bot.log", "data/backup_state.json",
            "data/unknown.json", "data/backups/auto-node-backup-old.zip",
        ):
            assert forbidden not in names, forbidden
        assert zf.namelist().count("manifest.json") == 1
    assert manifest["format"] == backupmod.BACKUP_FORMAT
    assert manifest["version"] == backupmod.BACKUP_VERSION
    assert manifest["created_at"] == 1760000000
    assert manifest["has_env"] is True
    assert sorted(manifest["data_files"]) == sorted(backupmod.DATA_FILES)
    assert manifest["files"][".env"]["size"] == len(open(os.path.join(root, ".env"), "rb").read())

    parsed = inspect_backup(info.path)
    assert parsed.filename == info.filename and parsed.sha256 == info.sha256
    assert parsed.size == info.size and parsed.has_env is True
    from_bytes = inspect_backup(raw)
    assert from_bytes.sha256 == info.sha256 and from_bytes.has_env is True
    assert from_bytes.path == "" and from_bytes.filename == ""

    # include_env=False leaves .env out of the archive and manifest
    out_no_env = tempfile.mkdtemp(prefix="pg-bk-noenv-")
    noenv = create_backup(root, data, backup_dir=out_no_env, now=1760000001, include_env=False)
    assert noenv.has_env is False
    with zipfile.ZipFile(noenv.path) as zf:
        assert ".env" not in zf.namelist()
        assert json.loads(zf.read("manifest.json"))["has_env"] is False
    assert inspect_backup(noenv.path).has_env is False

    # prune / list ordering (mtime + filename)
    prune_dir = tempfile.mkdtemp(prefix="pg-bk-prune-")
    created = []
    for i in range(5):
        stamp = 1760000100 + i
        item = create_backup(root, data, backup_dir=prune_dir, now=stamp)
        os.utime(item.path, (stamp, stamp))
        created.append(item)
    removed = prune_backups(prune_dir, 3)
    assert sorted(os.path.basename(p) for p in removed) == sorted(
        item.filename for item in created[:2]
    ), removed
    listed = list_backup_files(prune_dir)
    assert [item["filename"] for item in listed] == [
        item.filename for item in reversed(created[2:])
    ], listed
    assert all(item["size"] > 0 and item["mtime"] > 0 for item in listed)
    assert prune_backups(os.path.join(prune_dir, "missing"), 2) == []
    assert len(prune_backups(prune_dir, 0)) == 2
    assert len(list_backup_files(prune_dir)) == 1
    assert list_backup_files(os.path.join(prune_dir, "missing")) == []

    # missing required project files cannot be backed up
    bad_root, bad_data = _make_project(1)
    os.unlink(os.path.join(bad_root, "panel.py"))
    try:
        create_backup(bad_root, bad_data, backup_dir=tempfile.mkdtemp())
        raise AssertionError("backup without panel.py accepted")
    except BackupError as exc:
        assert "فایل‌های اصلی" in str(exc) and "panel.py" in str(exc), str(exc)

    # ---- archive validation / tampering ---------------------------------- #
    def pack(files_map, manifest_obj=None, manifest_raw=None, extras=None):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            if manifest_raw is not None:
                zf.writestr("manifest.json", manifest_raw)
            elif manifest_obj is not None:
                zf.writestr(
                    "manifest.json",
                    json.dumps(manifest_obj, ensure_ascii=False, sort_keys=True).encode("utf-8"),
                )
            for name, content in files_map.items():
                zf.writestr(name, content)
            for name, content in (extras or []):
                zf.writestr(name, content)
        return buf.getvalue()

    def expect_error(bad_raw, needle):
        try:
            inspect_backup(bad_raw)
        except BackupError as exc:
            assert needle in str(exc), (needle, str(exc))
            return
        raise AssertionError(f"expected BackupError containing {needle!r}")

    def refresh(m, name, content):
        m["files"][name] = {
            "sha256": hashlib.sha256(content).hexdigest(), "size": len(content),
        }

    def mcopy():
        return copy.deepcopy(manifest)

    expect_error(b"this is not a zip", "ZIP")
    expect_error(b"", "خالی")

    m = mcopy(); m["format"] = "something-else"
    expect_error(pack(base_files, m), "format")
    m = mcopy(); m["version"] = 2
    expect_error(pack(base_files, m), "نسخه")
    m = mcopy(); m["files"] = {}
    expect_error(pack(base_files, m), "لیست فایل")
    m = mcopy(); m["files"] = []
    expect_error(pack(base_files, m), "لیست فایل")
    m = mcopy(); m["files"]["bot.py"] = "bad"
    expect_error(pack(base_files, m), "اطلاعات manifest")
    m = mcopy(); m["files"]["bot.py"]["sha256"] = "zz" * 32
    expect_error(pack(base_files, m), "هش SHA-256")
    m = mcopy(); m["files"]["bot.py"]["size"] = True
    expect_error(pack(base_files, m), "در manifest معتبر نیست")
    m = mcopy(); m["files"]["bot.py"]["size"] += 1
    expect_error(pack(base_files, m), "اندازه فایل")
    m = mcopy(); m["files"]["/etc/passwd"] = {"sha256": "0" * 64, "size": 1}
    expect_error(pack(base_files, m), "یکسان نیست")
    expect_error(pack(base_files, None), "manifest.json")
    expect_error(pack(base_files, manifest_raw=b"{broken"), "JSON معتبر")
    expect_error(pack(base_files, manifest_raw=b"[]"), "ساختار manifest")
    expect_error(pack(base_files, manifest_obj=mcopy(), extras=[("notes.txt", b"x")]), "یکسان نیست")

    files2 = dict(base_files)
    del files2["panel.py"]
    m = mcopy(); del m["files"]["panel.py"]
    expect_error(pack(files2, m), "فایل‌های اصلی")

    files2 = dict(base_files)
    files2["bot.py"] = base_files["bot.py"].replace(b"VALUE = 1", b"VALUE = 9")
    assert len(files2["bot.py"]) == len(base_files["bot.py"])
    expect_error(pack(files2, mcopy()), "هش SHA-256")

    m = mcopy(); m["data_files"] = ["settings.json"]
    expect_error(pack(base_files, m), "فایل‌های داده")
    m = mcopy(); m["data_files"] = "settings.json"
    expect_error(pack(base_files, m), "فایل‌های داده")
    m = mcopy(); m["has_env"] = False
    expect_error(pack(base_files, m), ".env")
    m = mcopy(); m["has_env"] = "yes"
    expect_error(pack(base_files, m), ".env")

    files2 = dict(base_files); files2["data/settings.json"] = b"{broken"
    m = mcopy(); refresh(m, "data/settings.json", files2["data/settings.json"])
    expect_error(pack(files2, m), "JSON معتبر نیست")
    files2 = dict(base_files); files2["data/history.json"] = b"{}"
    m = mcopy(); refresh(m, "data/history.json", files2["data/history.json"])
    expect_error(pack(files2, m), "لیست JSON")
    files2 = dict(base_files); files2["monitor.py"] = b"def broken(:\n"
    m = mcopy(); refresh(m, "monitor.py", files2["monitor.py"])
    expect_error(pack(files2, m), "سینتکس")

    for evil_name in (
        "../evil.py", "/tmp/evil.py", "data/unknown.json", "data/backups/x.zip",
        "nested/bot.py", "data/../bot.py", "data\\settings.json",
    ):
        expect_error(pack(base_files, mcopy(), extras=[(evil_name, b"x")]), "غیرمجاز")
    expect_error(pack(base_files, mcopy(), extras=[("data/", b"")]), "پوشه")

    dup = io.BytesIO()
    with zipfile.ZipFile(dup, "w") as zf:
        zf.writestr("manifest.json", json.dumps(mcopy()))
        zf.writestr("bot.py", base_files["bot.py"])
        zf.writestr("bot.py", base_files["bot.py"])
    expect_error(dup.getvalue(), "تکراری")

    # encrypted flag (central + local headers patched to set bit 0)
    encrypted = bytearray(raw)
    cursor = 0
    while True:
        index = encrypted.find(b"PK\x03\x04", cursor)
        if index < 0:
            break
        flags = int.from_bytes(encrypted[index + 6:index + 8], "little") | 1
        encrypted[index + 6:index + 8] = flags.to_bytes(2, "little")
        cursor = index + 4
    cursor = 0
    while True:
        index = encrypted.find(b"PK\x01\x02", cursor)
        if index < 0:
            break
        flags = int.from_bytes(encrypted[index + 8:index + 10], "little") | 1
        encrypted[index + 8:index + 10] = flags.to_bytes(2, "little")
        cursor = index + 4
    expect_error(bytes(encrypted), "رمزگذاری")

    # size / count limits (declared header, actual extracted bytes, archive bytes)
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        zinfo = zf.getinfo("bot.py")
        try:
            backupmod._read_member_limited(zf, zinfo, 3)
            raise AssertionError("extracted-byte limit not enforced")
        except BackupError as exc:
            assert "بیشتر" in str(exc), str(exc)

    def with_limit(name, value):
        old = getattr(backupmod, name)
        setattr(backupmod, name, value)
        try:
            expect_error(raw, {  # each limit triggers its own check in _validate_archive
                "MAX_FILE_BYTES": "بیش از حد بزرگ",
                "MAX_TOTAL_BYTES": "حجم باز‌شده",
                "MAX_ARCHIVE_BYTES": "حجم فایل بکاپ",
                "MAX_FILES": "تعداد فایل",
            }[name])
        finally:
            setattr(backupmod, name, old)

    with_limit("MAX_FILE_BYTES", 16)
    with_limit("MAX_TOTAL_BYTES", 100)
    with_limit("MAX_ARCHIVE_BYTES", 32)
    with_limit("MAX_FILES", 2)

    # ---- restore: replaces project/data, removes stale data, safety backup - #
    proj, pdata = _make_project(1, include_env=True, include_history=False)
    snap_dir = tempfile.mkdtemp(prefix="pg-bk-snapsrc-")
    snap = create_backup(proj, pdata, backup_dir=snap_dir, now=1760000200)
    snap_raw = open(snap.path, "rb").read()
    v1_bot = open(os.path.join(proj, "bot.py"), encoding="utf-8").read()
    v1_env = open(os.path.join(proj, ".env"), encoding="utf-8").read()
    v1_readme = open(os.path.join(proj, "README.md"), encoding="utf-8").read()
    v1_settings = json.loads(open(os.path.join(pdata, "settings.json"), encoding="utf-8").read())
    v1_admins = json.loads(open(os.path.join(pdata, "admins.json"), encoding="utf-8").read())
    v1_monitor = json.loads(open(os.path.join(pdata, "monitor_state.json"), encoding="utf-8").read())

    # mutate everything to v2 and add data files absent from the snapshot
    for name in _PY_TEST_FILES:
        _write_text(os.path.join(proj, name), f"# mutated {name}\nVALUE = 2\n")
    _write_text(os.path.join(proj, ".env"), "BOT_TOKEN=secret-2\nADMIN_ID=1\n", 0o600)
    _write_text(os.path.join(proj, "README.md"), "# changed readme\n")
    _write_text(os.path.join(pdata, "settings.json"), json.dumps({"log_level": "DEBUG", "version": 2}))
    _write_text(os.path.join(pdata, "admins.json"), json.dumps({"2": {"added_by": 1}}))
    _write_text(os.path.join(pdata, "monitor_state.json"), json.dumps({"changed": True}))
    _write_text(os.path.join(pdata, "history.json"), json.dumps([{"ts": 200, "node_name": "new"}]))
    _write_text(os.path.join(pdata, "bot.log"), "log-v2\n")
    _write_text(os.path.join(pdata, "backups", "auto-node-backup-old.zip"), "old-archive-2\n")
    _write_text(os.path.join(pdata, "scratch.json"), '{"keep":true}')
    safety_dir = tempfile.mkdtemp(prefix="pg-bk-safety-")
    result = restore_backup(snap_raw, proj, pdata, safety_dir=safety_dir, now=1760000300)

    assert open(os.path.join(proj, "bot.py"), encoding="utf-8").read() == v1_bot
    assert open(os.path.join(proj, ".env"), encoding="utf-8").read() == v1_env
    assert open(os.path.join(proj, "README.md"), encoding="utf-8").read() == v1_readme
    assert json.loads(open(os.path.join(pdata, "settings.json"), encoding="utf-8").read()) == v1_settings
    assert json.loads(open(os.path.join(pdata, "admins.json"), encoding="utf-8").read()) == v1_admins
    assert json.loads(open(os.path.join(pdata, "monitor_state.json"), encoding="utf-8").read()) == v1_monitor
    assert result.data_files_removed == ["history.json"], result.data_files_removed
    assert not os.path.exists(os.path.join(pdata, "history.json"))
    assert sorted(result.data_files_restored) == [
        "admins.json", "last_install.json", "monitor_state.json",
        "servers.json", "settings.json",
    ], result.data_files_restored
    assert "bot.py" in result.files_restored and "data/settings.json" in result.files_restored
    # excluded runtime files are left untouched and never removed
    assert open(os.path.join(pdata, "bot.log"), encoding="utf-8").read() == "log-v2\n"
    assert open(os.path.join(pdata, "backups", "auto-node-backup-old.zip"), encoding="utf-8").read() == "old-archive-2\n"
    assert json.loads(open(os.path.join(pdata, "scratch.json"), encoding="utf-8").read()) == {"keep": True}
    assert os.path.exists(os.path.join(pdata, "backup_state.json"))
    assert stat.S_IMODE(os.stat(os.path.join(proj, ".env")).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(os.path.join(proj, "bot.py")).st_mode) == 0o644
    assert stat.S_IMODE(os.stat(os.path.join(proj, "setup-vps.sh")).st_mode) == 0o755
    assert stat.S_IMODE(os.stat(os.path.join(pdata, "settings.json")).st_mode) == 0o600
    for walk_root, _dirs, names in os.walk(proj):
        assert not any(n.startswith(".restore-") for n in names), (walk_root, names)

    # safety backup captures the pre-restore (v2) state and is itself valid
    assert result.safety_backup and os.path.dirname(result.safety_backup) == os.path.abspath(safety_dir)
    safety = inspect_backup(result.safety_backup)
    assert safety.filename == os.path.basename(result.safety_backup)
    with zipfile.ZipFile(result.safety_backup) as zf:
        assert zf.read("bot.py").decode() == "# mutated bot.py\nVALUE = 2\n"
        assert json.loads(zf.read("data/settings.json"))["version"] == 2
        assert "data/history.json" in zf.namelist()

    # invalid archive is rejected before any project/data change or safety backup
    _write_text(os.path.join(proj, "bot.py"), "# current\nVALUE = 3\n")
    current_bot = open(os.path.join(proj, "bot.py"), encoding="utf-8").read()
    safety_before = set(os.listdir(safety_dir))
    for bad_raw, needle in (
        (b"not a zip", "ZIP"),
        (snap_raw[:-30], "ZIP"),
        (b"", "خالی"),
    ):
        try:
            restore_backup(bad_raw, proj, pdata, safety_dir=safety_dir)
            raise AssertionError("invalid archive restored")
        except BackupError as exc:
            assert needle in str(exc), (needle, str(exc))
        assert open(os.path.join(proj, "bot.py"), encoding="utf-8").read() == current_bot
        assert set(os.listdir(safety_dir)) == safety_before
        assert bst_has_settings(pdata)

    print("BACKUP_ARCHIVE_RESTORE_OK")


def bst_has_settings(data_dir):
    with open(os.path.join(data_dir, "settings.json"), encoding="utf-8") as fh:
        return isinstance(json.load(fh), dict)


class _FakeBackupBot:
    def __init__(self):
        self.sent = []
        self.fail = None
        self.download_bytes = None
        self.download_error = None

    async def send_document(self, chat_id, document, caption=None, **kw):
        if self.fail is not None:
            raise self.fail
        path = getattr(document, "path", str(document))
        self.sent.append(
            {
                "chat_id": chat_id,
                "path": path,
                "filename": getattr(document, "filename", os.path.basename(path)),
                "caption": caption or "",
                "kw": kw,
            }
        )

    async def download(self, document, destination):
        if self.download_error is not None:
            raise self.download_error
        destination.write(self.download_bytes or b"")


async def test_backup_scheduler():
    project, data = _make_project(1, include_env=True, include_history=False)
    os.unlink(os.path.join(data, "backup_state.json"))
    bstore = Store(data, OWNER)
    fakebot = _FakeBackupBot()
    saved = (
        botmod.BASE_DIR, botmod.DATA_DIR, botmod.store, botmod.BOT,
        botmod.RESTORE_RESTART_HOOK,
    )
    botmod.BASE_DIR, botmod.DATA_DIR = project, data
    botmod.store, botmod.BOT = bstore, fakebot
    try:
        settings = bstore.settings()
        assert settings["backup_enabled"] is True
        assert settings["backup_interval_hours"] == 24 and settings["backup_keep"] == 7
        assert botmod.BACKUP_CHECK_SECONDS == 60 and botmod.BACKUP_RETRY_SECONDS == 900
        assert botmod._backup_due_at() == 0 and botmod._backup_due() is True

        # first cycle sends immediately and records state
        first = await botmod.run_backup_cycle(fakebot)
        assert first is not None and len(fakebot.sent) == 1
        sent = fakebot.sent[-1]
        assert sent["chat_id"] == OWNER and os.path.exists(sent["path"])
        assert os.path.dirname(first.path) == os.path.abspath(os.path.join(data, "backups"))
        assert stat.S_IMODE(os.stat(first.path).st_mode) == 0o600
        assert first.filename in sent["caption"] and "خودکار" in sent["caption"]
        assert ".env" in sent["caption"] and "محرمانه" in sent["caption"]
        state = bstore.backup_state()
        assert state["last_sent_at"] > 0 and state["last_attempt_at"] > 0
        assert state["last_file"] == first.filename and state["last_size"] == first.size
        assert state["last_error"] == ""
        assert botmod._backup_due() is False
        assert await botmod.run_backup_cycle(fakebot) is None
        assert len(fakebot.sent) == 1

        # not due again until the interval expires
        now = int(time.time())
        old_time = now - 24 * 3600 - 5
        bstore.set_backup_state(last_sent_at=old_time, last_attempt_at=old_time)
        assert botmod._backup_due() is True

        # failed send records error/attempt, keeps last_sent, retries in 15 min
        old_sent = bstore.backup_state()["last_sent_at"]
        old_attempt = bstore.backup_state()["last_attempt_at"]
        fakebot.fail = RuntimeError("telegram down")
        try:
            await botmod.run_backup_cycle(fakebot)
            raise AssertionError("failed backup send did not raise")
        except BackupError as exc:
            assert "ارسال بکاپ ناموفق" in str(exc) and "telegram down" in str(exc), str(exc)
        failed = bstore.backup_state()
        assert failed["last_sent_at"] == old_sent
        assert failed["last_attempt_at"] >= old_sent + 24 * 3600
        assert failed["last_error"] and "telegram down" in failed["last_error"]
        assert len(fakebot.sent) == 1
        expected_due = max(
            failed["last_sent_at"] + 24 * 3600,
            failed["last_attempt_at"] + botmod.BACKUP_RETRY_SECONDS,
        )
        assert botmod._backup_due_at() == expected_due, (botmod._backup_due_at(), expected_due)
        assert botmod._backup_due() is False
        # before the retry window no new attempt is made
        assert await botmod.run_backup_cycle(fakebot) is None and len(fakebot.sent) == 1
        # after 15 minutes retry succeeds and clears the error
        fakebot.fail = None
        bstore.set_backup_state(last_attempt_at=expected_due - botmod.BACKUP_RETRY_SECONDS)
        bstore.set_backup_state(last_attempt_at=now - botmod.BACKUP_RETRY_SECONDS - 1)
        assert botmod._backup_due() is True
        second = await botmod.run_backup_cycle(fakebot)
        assert second is not None and len(fakebot.sent) == 2
        recovered = bstore.backup_state()
        assert recovered["last_error"] == "" and recovered["last_file"] == second.filename
        assert recovered["last_sent_at"] >= now
        assert botmod._backup_due() is False

        # first attempt ever fails: retry is scheduled 15 minutes later
        os.unlink(os.path.join(data, "backup_state.json"))
        fakebot.fail = RuntimeError("connection reset")
        try:
            await botmod.run_backup_cycle(fakebot)
            raise AssertionError("initial failed backup did not raise")
        except BackupError:
            pass
        first_fail = bstore.backup_state()
        assert first_fail["last_sent_at"] == 0 and first_fail["last_attempt_at"] > 0
        assert "connection reset" in first_fail["last_error"]
        assert botmod._backup_due_at() == first_fail["last_attempt_at"] + 900
        assert botmod._backup_due() is False
        fakebot.fail = None
        retry_now = int(time.time())
        bstore.set_backup_state(last_attempt_at=retry_now - 901)
        assert botmod._backup_due() is True
        assert await botmod.run_backup_cycle(fakebot) is not None

        # disabled: never due, cycles do nothing
        bstore.set_setting("backup_enabled", False)
        assert botmod._backup_due_at() is None and botmod._backup_due() is False
        sent_count = len(fakebot.sent)
        assert await botmod.run_backup_cycle(fakebot) is None
        assert len(fakebot.sent) == sent_count
        bstore.set_setting("backup_enabled", True)

        # no bot available -> failure recorded, not a crash
        try:
            await botmod.perform_backup_send(None, reason="manual")
            raise AssertionError("backup without bot did not fail")
        except BackupError as exc:
            assert "ربات" in str(exc)
        assert "ربات" in bstore.backup_state()["last_error"]

        # status text reports settings/state/archives without leaking secrets
        status = botmod.backup_status_text()
        for needle in ("بکاپ خودکار", "فعال", "هر <b>24</b> ساعت", "محرمانه", ".env"):
            assert needle in status, (needle, status)
        assert "ssh-secret" not in status and "secret-1" not in status
    finally:
        botmod.BASE_DIR, botmod.DATA_DIR, botmod.store, botmod.BOT, botmod.RESTORE_RESTART_HOOK = saved
    print("BACKUP_SCHEDULER_OK")


async def test_backup_handlers():
    project, data = _make_project(1, include_env=True, include_history=False)
    bstore = Store(data, OWNER)
    fakebot = _FakeBackupBot()
    saved = (
        botmod.BASE_DIR, botmod.DATA_DIR, botmod.store, botmod.BOT,
        botmod.RESTORE_RESTART_HOOK,
    )
    botmod.BASE_DIR, botmod.DATA_DIR = project, data
    botmod.store, botmod.BOT = bstore, fakebot
    try:
        # owner-only menu
        call = FakeCall("backup:menu", ADMIN)
        await botmod.cb_backup_menu(call, FakeState())
        assert "فقط مالک" in call.message.sent[-1].initial and not call.message.edits
        state = FakeState()
        state.state = "stale"
        call = FakeCall("backup:menu", OWNER)
        await botmod.cb_backup_menu(call, state)
        menu_text, menu_kb = call.message.edits[-1]
        cbs = kb_callbacks(menu_kb)
        for cb in ("backup:send", "backup:interval", "backup:keep", "backup:toggle", "backup:restore"):
            assert cb in cbs, (cb, cbs)
        assert "بکاپ خودکار" in menu_text and "فعال" in menu_text
        assert "secret-1" not in menu_text and "ssh-secret" not in menu_text
        assert state.state is None

        # toggle on/off (owner only)
        call = FakeCall("backup:toggle", ADMIN)
        await botmod.cb_backup_toggle(call, FakeState())
        assert bstore.settings()["backup_enabled"] is True
        assert "فقط مالک" in call.message.sent[-1].initial
        call = FakeCall("backup:toggle", OWNER)
        await botmod.cb_backup_toggle(call, FakeState())
        assert bstore.settings()["backup_enabled"] is False
        assert "غیرفعال شد" in call.message.edits[-1][0]
        call = FakeCall("backup:toggle", OWNER)
        await botmod.cb_backup_toggle(call, FakeState())
        assert bstore.settings()["backup_enabled"] is True
        assert "فعال شد" in call.message.edits[-1][0]

        # interval opens an inline hour picker, owner only
        call = FakeCall("backup:interval", ADMIN)
        await botmod.cb_backup_interval(call, FakeState())
        assert bstore.settings()["backup_interval_hours"] == 24
        assert "فقط مالک" in call.message.sent[-1].initial and not call.message.edits
        state = FakeState()
        state.state = "stale"
        call = FakeCall("backup:interval", OWNER)
        await botmod.cb_backup_interval(call, state)
        assert state.state is None
        picker_text, picker_kb = call.message.edits[-1]
        assert "بازه فعلی: هر <b>24</b> ساعت" in picker_text
        picker_rows = [
            [(b.text, b.callback_data) for b in row]
            for row in picker_kb.inline_keyboard
        ]
        picker_buttons = [pair for row in picker_rows for pair in row]
        picker_cbs = [cb for _text, cb in picker_buttons]
        for hours in botmod.BACKUP_INTERVAL_CHOICES:
            assert f"backup:interval:{hours}" in picker_cbs, picker_cbs
            assert any(
                text == f"{'✅ ' if hours == 24 else ''}{hours} ساعت"
                and cb == f"backup:interval:{hours}"
                for text, cb in picker_buttons
            ), picker_buttons
        assert "backup:menu" in picker_cbs and "backup:interval" not in picker_cbs
        assert all(len(row) <= 3 for row in picker_rows), picker_rows

        # non-owner cannot change the interval through a choice button
        call = FakeCall("backup:interval:48", ADMIN)
        await botmod.cb_backup_interval_pick(call, FakeState())
        assert bstore.settings()["backup_interval_hours"] == 24
        assert "فقط مالک" in call.message.sent[-1].initial and not call.message.edits

        # invalid choices are rejected, settings unchanged, picker stays available
        call = FakeCall("backup:interval:99", OWNER)
        await botmod.cb_backup_interval_pick(call, FakeState())
        assert bstore.settings()["backup_interval_hours"] == 24
        invalid_text, invalid_kb = call.message.edits[-1]
        assert "معتبر نیست" in invalid_text
        assert "backup:interval:48" in kb_callbacks(invalid_kb)
        assert "backup:menu" in kb_callbacks(invalid_kb)
        call = FakeCall("backup:interval:abc", OWNER)
        await botmod.cb_backup_interval_pick(call, FakeState())
        assert bstore.settings()["backup_interval_hours"] == 24
        assert "معتبر نیست" in call.message.edits[-1][0]

        # owner picks 48h inline; menu shows the new interval and the picker marks it
        call = FakeCall("backup:interval:48", OWNER)
        await botmod.cb_backup_interval_pick(call, FakeState())
        assert bstore.settings()["backup_interval_hours"] == 48
        assert "48" in call.message.edits[-1][0]
        assert "backup:send" in kb_callbacks(call.message.edits[-1][1])

        call = FakeCall("backup:interval:6", OWNER)
        await botmod.cb_backup_interval_pick(call, FakeState())
        assert bstore.settings()["backup_interval_hours"] == 6
        assert "<b>6</b>" in call.message.edits[-1][0]
        call = FakeCall("backup:interval", OWNER)
        await botmod.cb_backup_interval(call, FakeState())
        picker_text, picker_kb = call.message.edits[-1]
        assert "بازه فعلی: هر <b>6</b> ساعت" in picker_text
        buttons_after = [
            (b.text, b.callback_data)
            for row in picker_kb.inline_keyboard for b in row
        ]
        assert ("✅ 6 ساعت", "backup:interval:6") in buttons_after, buttons_after
        call = FakeCall("backup:interval:48", OWNER)
        await botmod.cb_backup_interval_pick(call, FakeState())
        assert bstore.settings()["backup_interval_hours"] == 48

        # keep cycles 30 -> 3 and prunes existing archives to the new limit
        bstore.set_setting("backup_keep", 30)
        shutil.rmtree(os.path.join(data, "backups"), ignore_errors=True)
        for i in range(6):
            item = create_backup(project, data, backup_dir=os.path.join(data, "backups"), now=1760000400 + i)
            os.utime(item.path, (1760000400 + i, 1760000400 + i))
        assert len(list_backup_files(os.path.join(data, "backups"))) == 6
        call = FakeCall("backup:keep", OWNER)
        await botmod.cb_backup_keep(call, FakeState())
        assert bstore.settings()["backup_keep"] == 3
        assert len(list_backup_files(os.path.join(data, "backups"))) == 3
        assert "<b>3</b>" in call.message.edits[-1][0]
        call = FakeCall("backup:keep", ADMIN)
        await botmod.cb_backup_keep(call, FakeState())
        assert bstore.settings()["backup_keep"] == 3
        assert "فقط مالک" in call.message.sent[-1].initial

        # manual backup send (owner) -> fake Telegram gets the ZIP
        fakebot.sent.clear()
        call = FakeCall("backup:send", OWNER)
        await botmod.cb_backup_send(call, FakeState())
        assert len(fakebot.sent) == 1 and fakebot.sent[-1]["chat_id"] == OWNER
        send_text = call.message.sent[-1].edits[-1][0]
        assert "بکاپ ساخته و به گفتگوی مالک ارسال شد" in send_text
        assert fakebot.sent[-1]["filename"].endswith(".zip")
        assert "دستی" in fakebot.sent[-1]["caption"] and ".env" in fakebot.sent[-1]["caption"]
        assert "secret-1" not in send_text
        # non-owner cannot send
        count = len(fakebot.sent)
        call = FakeCall("backup:send", ADMIN)
        await botmod.cb_backup_send(call, FakeState())
        assert len(fakebot.sent) == count
        assert "فقط مالک" in call.message.sent[-1].initial
        # send failure is reported in the status message
        fakebot.fail = RuntimeError("boom")
        call = FakeCall("backup:send", OWNER)
        await botmod.cb_backup_send(call, FakeState())
        fail_text = call.message.sent[-1].edits[-1][0]
        assert "ارسال بکاپ ناموفق" in fail_text and "boom" in fail_text
        fakebot.fail = None

        # restore entry point is owner-only and sets the upload state
        state = FakeState()
        call = FakeCall("backup:restore", ADMIN)
        await botmod.cb_backup_restore(call, state)
        assert state.state is None and "فقط مالک" in call.message.sent[-1].initial
        state = FakeState()
        call = FakeCall("backup:restore", OWNER)
        await botmod.cb_backup_restore(call, state)
        assert state.state == botmod.BackupFlow.waiting_file
        restore_prompt = call.message.edits[-1][0]
        assert "بازیابی از فایل بکاپ" in restore_prompt and "<b>ZIP</b>" in restore_prompt
        assert "Document" in restore_prompt

        # Settings "ری استور" is the same owner-only entry point and upload flow
        state = FakeState()
        state.state = "stale"
        call = FakeCall("set:restore", ADMIN)
        await botmod.cb_settings_restore(call, state)
        assert state.state == "stale" and "فقط مالک" in call.message.sent[-1].initial
        assert not call.message.edits
        state = FakeState()
        state.state = "stale"
        call = FakeCall("set:restore", OWNER)
        await botmod.cb_settings_restore(call, state)
        assert state.state == botmod.BackupFlow.waiting_file
        settings_prompt, settings_markup = call.message.edits[-1]
        assert "بازیابی از فایل بکاپ" in settings_prompt and "ری‌استور" in settings_prompt
        assert "<b>ZIP</b>" in settings_prompt and "Document" in settings_prompt
        assert kb_callbacks(settings_markup) == ["flow:cancel"]

        hook_calls = []
        botmod.RESTORE_RESTART_HOOK = lambda: hook_calls.append("restart")

        # invalid upload: rejected, no restart, state cleared
        fakebot.download_bytes = b"junk"
        msg = FakeMsg(OWNER)
        msg.document = SimpleNamespace(file_size=4)
        state = FakeState(); state.state = botmod.BackupFlow.waiting_file
        await botmod.step_backup_restore_document(msg, state)
        error_text = msg.sent[-1].edits[-1][0]
        assert "بازیابی بکاپ انجام نشد" in error_text and not hook_calls
        assert state.state is None

        # oversized upload is rejected before download
        fakebot.download_bytes = None
        msg = FakeMsg(OWNER)
        msg.document = SimpleNamespace(file_size=botmod.BACKUP_MAX_UPLOAD_BYTES + 1)
        state = FakeState(); state.state = botmod.BackupFlow.waiting_file
        await botmod.step_backup_restore_document(msg, state)
        assert "بیش از حد مجاز" in msg.sent[-1].initial
        assert state.state == botmod.BackupFlow.waiting_file

        # download failure keeps the flow in waiting_file and reports the error
        fakebot.download_error = RuntimeError("network broke")
        msg = FakeMsg(OWNER)
        msg.document = SimpleNamespace(file_size=10)
        state = FakeState(); state.state = botmod.BackupFlow.waiting_file
        await botmod.step_backup_restore_document(msg, state)
        assert "دریافت فایل بکاپ ناموفق" in msg.sent[-1].initial
        assert state.state == botmod.BackupFlow.waiting_file
        fakebot.download_error = None

        # non-owner upload is denied and never restores/restarts
        fakebot.download_bytes = b"anything"
        msg = FakeMsg(ADMIN)
        msg.document = SimpleNamespace(file_size=8)
        state = FakeState(); state.state = botmod.BackupFlow.waiting_file
        await botmod.step_backup_restore_document(msg, state)
        assert "فقط مالک" in msg.sent[-1].initial and state.state is None and not hook_calls

        # text in the file state gets a clear hint
        msg = FakeMsg(OWNER)
        msg.text = "hello"
        state = FakeState(); state.state = botmod.BackupFlow.waiting_file
        await botmod.step_backup_restore_text(msg, state)
        assert "Document" in msg.sent[-1].initial and "/" in msg.sent[-1].initial

        # valid owner upload restores files, removes stale data, creates safety backup, restarts
        snap_dir = tempfile.mkdtemp(prefix="pg-bk-handler-snap-")
        snap = create_backup(project, data, backup_dir=snap_dir, now=1760000500)
        snap_raw = open(snap.path, "rb").read()
        snap_bot = open(os.path.join(project, "bot.py"), encoding="utf-8").read()
        snap_interval = bstore.settings()["backup_interval_hours"]
        _write_text(os.path.join(project, "bot.py"), "# mutated by handler test\nVALUE = 77\n")
        bstore.set_setting("backup_interval_hours", 12)
        _write_text(os.path.join(data, "history.json"), json.dumps([{"later": True}]))
        backups_before = len(list_backup_files(os.path.join(data, "backups")))
        fakebot.download_bytes = snap_raw
        msg = FakeMsg(OWNER)
        msg.document = SimpleNamespace(file_size=len(snap_raw))
        state = FakeState(); state.state = botmod.BackupFlow.waiting_file
        await botmod.step_backup_restore_document(msg, state)
        success_text = msg.sent[-1].edits[-1][0]
        assert "بازیابی بکاپ کامل شد" in success_text, success_text
        assert "history.json" in success_text and "ری‌استارت" in success_text
        assert state.state is None and hook_calls == ["restart"]
        assert open(os.path.join(project, "bot.py"), encoding="utf-8").read() == snap_bot
        assert not os.path.exists(os.path.join(data, "history.json"))
        assert bstore.settings()["backup_interval_hours"] == snap_interval
        # safety archive added to data/backups (unless pruning kept count equal)
        backups_after = list_backup_files(os.path.join(data, "backups"))
        assert backups_after, "no backups after restore"
        assert len(backups_after) >= min(3, backups_before + 1)

        # text handler also ignores non-owner
        msg = FakeMsg(ADMIN)
        msg.text = "hello"
        state = FakeState(); state.state = botmod.BackupFlow.waiting_file
        await botmod.step_backup_restore_text(msg, state)
        assert state.state is None and not msg.sent
    finally:
        botmod.BASE_DIR, botmod.DATA_DIR, botmod.store, botmod.BOT, botmod.RESTORE_RESTART_HOOK = saved
    print("BACKUP_HANDLERS_OK")


test_backup_archive_and_restore()
asyncio.run(test_backup_scheduler())
asyncio.run(test_backup_handlers())
asyncio.run(run_bot_handler_tests())
asyncio.run(run_rebecca_bot_handler_tests())
test_multi_panel_storage()
asyncio.run(test_multi_panel_handlers())
asyncio.run(test_ui_navigation_and_logs_security())
asyncio.run(test_rebecca_cert_swap_helpers())
asyncio.run(test_panel_replace())
server.shutdown()
rb_server.shutdown()
rb_prefix_server.shutdown()
print("ALL_PANEL_TESTS_OK")
