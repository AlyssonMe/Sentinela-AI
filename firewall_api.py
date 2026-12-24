from typing import Literal
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from firewall_manager import FirewallError, FirewallManager, has_net_admin, read_connections


app = FastAPI(title="Sentinela AI Firewall API", version="1.0.0")
firewall = FirewallManager()


class PortPayload(BaseModel):
    protocol: str
    port: int = Field(ge=1, le=65535)


class BlockIpPayload(BaseModel):
    address: str
    direction: Literal["incoming", "outgoing"] = "outgoing"


class UnblockIpPayload(BaseModel):
    address: str
    direction: Literal["incoming", "outgoing", "both"] = "outgoing"


@app.exception_handler(FirewallError)
async def handle_firewall_error(_request: Request, error: FirewallError):
    return JSONResponse(status_code=error.status, content={"error": str(error)})


def ensure_local_origin(request: Request):
    origin = request.headers.get("origin")
    if not origin:
        return
    parsed = urlparse(origin)
    allowed_hosts = {"127.0.0.1", "localhost", "::1"}
    if parsed.scheme not in ("http", "https") or parsed.hostname not in allowed_hosts:
        raise FirewallError(403, "Ações do firewall aceitam somente origens locais")


def _status():
    try:
        return firewall.status()
    except FirewallError as error:
        direct = has_net_admin()
        polkit = firewall.has_helper()
        actions_available = firewall.has_actions_available()
        return {
            "available": False,
            "backend": "iptables",
            "enabled": None,
            "rulesCount": None,
            "rulesAvailable": False,
            "actionsAvailable": actions_available,
            "directActionsAvailable": direct,
            "polkitAvailable": polkit,
            "needsPolkit": polkit and not direct,
            "rules": [],
            "error": str(error),
            "notice": None,
        }


@app.get("/api/iptables/rules")
def get_rules():
    return _status()


@app.get("/api/iptables/connections")
def get_connections():
    return read_connections()


@app.post("/api/iptables/block-port")
def block_port(payload: PortPayload, request: Request):
    ensure_local_origin(request)
    return firewall.perform_privileged("block-port", payload.protocol, payload.port)


@app.post("/api/iptables/unblock-port")
def unblock_port(payload: PortPayload, request: Request):
    ensure_local_origin(request)
    return firewall.perform_privileged("unblock-port", payload.protocol, payload.port)


@app.post("/api/iptables/block-ip")
def block_ip(payload: BlockIpPayload, request: Request):
    ensure_local_origin(request)
    return firewall.perform_privileged("block-ip", payload.address, payload.direction)


@app.post("/api/iptables/unblock-ip")
def unblock_ip(payload: UnblockIpPayload, request: Request):
    ensure_local_origin(request)
    return firewall.perform_privileged("unblock-ip", payload.address, payload.direction)


@app.post("/api/iptables/save")
def save_rules(request: Request):
    ensure_local_origin(request)
    return firewall.perform_privileged("save")
