"""Publish a fixed, allowlisted snapshot of GNS3-managed SSH proxy containers.

This optional worker is the only service that mounts Docker's socket. It has no
HTTP listener and accepts no caller-supplied Docker operations. The public proxy
API reads only its bounded JSON snapshot from a shared volume.
"""

import asyncio
import ipaddress
import json
import logging
import os
import re
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import quote

import docker
import httpx

logger = logging.getLogger("gns3_proxy_discovery_helper")

OUTPUT_FILE = Path("/run/gns3-proxy-discovery/proxies.json")
MAX_OUTPUT_BYTES = 64 * 1024
MAX_PROXY_ENTRIES = 64
MAX_CONTAINER_SCAN = 512
MAX_CONTROLLER_CONCURRENCY = 8
DEFAULT_INTERVAL_SECONDS = 30
MIN_INTERVAL_SECONDS = 5
MAX_INTERVAL_SECONDS = 120
ALLOWED_IMAGE_REPOSITORIES = {
    "chistokhinsv/gns3-ssh-proxy",
    "docker.io/chistokhinsv/gns3-ssh-proxy",
}
HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
MOUNT_PATH_RE = re.compile(
    r"^/opt/gns3/projects/([0-9a-fA-F-]{36})/project-files/docker/([0-9a-fA-F-]{36})(?:/|$)"
)


def _positive_int_env(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise RuntimeError(f"{name} must be an integer in the supported range") from None
    if not minimum <= value <= maximum:
        raise RuntimeError(f"{name} must be an integer in the supported range")
    return value


def _controller_host() -> str:
    host = os.getenv("CONTROLLER_HOST", "localhost").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if (
        not host
        or "%" in host
        or any(ch.isspace() or ord(ch) < 0x21 for ch in host)
        or any(ch in host for ch in "/?#@")
    ):
        raise RuntimeError("Controller host configuration is invalid")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        ascii_host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        raise RuntimeError("Controller host configuration is invalid") from None
    if not ascii_host or len(ascii_host) > 253:
        raise RuntimeError("Controller host configuration is invalid")
    if any(not HOST_LABEL_RE.fullmatch(label) for label in ascii_host.split(".")):
        raise RuntimeError("Controller host configuration is invalid")
    return ascii_host


def _controller_base_url() -> str:
    host = _controller_host()
    if ":" in host:
        host = f"[{host}]"
    try:
        port = int(os.getenv("CONTROLLER_PORT", "80"))
    except ValueError:
        raise RuntimeError("Controller port configuration is invalid") from None
    if not 1 <= port <= 65535:
        raise RuntimeError("Controller port configuration is invalid")
    return f"http://{host}:{port}"


def _canonical_uuid(value: Any) -> str | None:
    if not isinstance(value, str) or len(value) != 36:
        return None
    try:
        canonical = str(uuid.UUID(value))
    except ValueError:
        return None
    return canonical if value.lower() == canonical else None


def _is_expected_image(image: Any) -> bool:
    if not isinstance(image, str) or len(image) > 256:
        return False
    repository = image.split("@", 1)[0].rsplit(":", 1)[0]
    return repository in ALLOWED_IMAGE_REPOSITORIES


class ControllerClient:
    """Minimal controller client for the one required node-console lookup."""

    def __init__(self, client: httpx.AsyncClient, base_url: str):
        self.client = client
        self.base_url = base_url
        self.username = os.getenv("CONTROLLER_USERNAME", "admin")
        self.password = os.getenv("CONTROLLER_PASSWORD", "")
        self.token: str | None = None
        self._auth_lock = asyncio.Lock()

    async def authenticate(self) -> None:
        response = await self.client.post(
            f"{self.base_url}/v3/access/users/authenticate",
            json={"username": self.username, "password": self.password},
        )
        response.raise_for_status()
        token = response.json().get("access_token")
        if not isinstance(token, str) or not token or len(token) > 8192:
            raise RuntimeError("Controller authentication response is invalid")
        self.token = token

    async def _get_token(self) -> str:
        async with self._auth_lock:
            if self.token is None:
                await self.authenticate()
            assert self.token is not None
            return self.token

    async def console_port(self, project_id: str, node_id: str) -> int | None:
        path = (
            f"/v3/projects/{quote(project_id, safe='')}/nodes/"
            f"{quote(node_id, safe='')}"
        )
        token = await self._get_token()
        response = await self.client.get(
            f"{self.base_url}{path}", headers={"Authorization": f"Bearer {token}"}
        )
        if response.status_code == 401:
            async with self._auth_lock:
                if self.token == token:
                    self.token = None
                if self.token is None:
                    await self.authenticate()
                token = self.token
            response = await self.client.get(
                f"{self.base_url}{path}",
                headers={"Authorization": f"Bearer {token}"},
            )
        response.raise_for_status()
        port = response.json().get("console")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            return None
        return port


async def discover_snapshot(docker_client: docker.DockerClient) -> list[dict[str, Any]]:
    controller_host = _controller_host()
    base_url = _controller_base_url()
    proxies: list[dict[str, Any]] = []

    async with httpx.AsyncClient(timeout=httpx.Timeout(10.0, connect=5.0), trust_env=False) as http:
        controller = ControllerClient(http, base_url)
        containers = docker_client.containers.list(limit=MAX_CONTAINER_SCAN + 1)
        if len(containers) > MAX_CONTAINER_SCAN:
            raise RuntimeError("Docker container scan exceeds the supported limit")

        candidates = []
        for container in containers:
            listed_image = container.attrs.get("Image", "")
            listed_repo = listed_image.split("@", 1)[0].rsplit(":", 1)[0]
            if listed_repo not in ALLOWED_IMAGE_REPOSITORIES:
                continue

            candidates.append(container)
            if len(candidates) > MAX_PROXY_ENTRIES:
                raise RuntimeError("Proxy container scan exceeds the supported limit")

        semaphore = asyncio.Semaphore(MAX_CONTROLLER_CONCURRENCY)

        async def inspect_candidate(container) -> dict[str, Any] | None:
            async with semaphore:
                await asyncio.to_thread(container.reload)
                attrs = container.attrs
                config = attrs.get("Config", {})
                image = config.get("Image", "")
                if attrs.get("Path") != "/gns3/init.sh" or not _is_expected_image(image):
                    return None

                hostname = config.get("Hostname")
                if (
                    not isinstance(hostname, str)
                    or not hostname
                    or hostname != hostname.strip()
                    or len(hostname) > 128
                    or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in hostname)
                ):
                    return None

                project_id: str | None = None
                node_id: str | None = None
                for mount in attrs.get("Mounts", []):
                    source = mount.get("Source", "")
                    if not isinstance(source, str):
                        continue
                    match = MOUNT_PATH_RE.match(source)
                    if match:
                        project_id = _canonical_uuid(match.group(1))
                        node_id = _canonical_uuid(match.group(2))
                        break
                if not project_id or not node_id:
                    return None

                console_port = await controller.console_port(project_id, node_id)
                if console_port is None:
                    return None
                url_host = f"[{controller_host}]" if ":" in controller_host else controller_host
                url = f"http://{url_host}:{console_port}"

                container_id = attrs.get("Id", "")
                if not isinstance(container_id, str) or not re.fullmatch(
                    r"[0-9a-fA-F]{12,64}", container_id
                ):
                    return None
                return {
                    "proxy_id": node_id,
                    "hostname": hostname,
                    "project_id": project_id,
                    "container_id": container_id[:12],
                    "image": image,
                    "url": url,
                    "console_port": console_port,
                }

        discovered = await asyncio.gather(
            *(inspect_candidate(container) for container in candidates)
        )
        proxies.extend(record for record in discovered if record is not None)

    proxy_ids = [record["proxy_id"] for record in proxies]
    if len(proxy_ids) != len(set(proxy_ids)):
        raise RuntimeError("Discovery found duplicate proxy IDs")

    return proxies


def write_snapshot(proxies: list[dict[str, Any]]) -> None:
    payload = json.dumps(
        {"generated_at": time.time(), "proxies": proxies},
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    if len(payload) > MAX_OUTPUT_BYTES:
        raise RuntimeError("Proxy discovery snapshot exceeds the supported size")

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    temp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=OUTPUT_FILE.parent,
            prefix=".proxies-",
            delete=False,
        ) as temp_file:
            temp_path = temp_file.name
            temp_file.write(payload)
            temp_file.flush()
            os.fsync(temp_file.fileno())
        os.chmod(temp_path, 0o644)
        os.replace(temp_path, OUTPUT_FILE)
    finally:
        if temp_path and os.path.exists(temp_path):
            os.unlink(temp_path)


async def run() -> None:
    interval = _positive_int_env(
        "PROXY_DISCOVERY_INTERVAL_SECONDS",
        DEFAULT_INTERVAL_SECONDS,
        MIN_INTERVAL_SECONDS,
        MAX_INTERVAL_SECONDS,
    )
    docker_client = docker.from_env(timeout=5)
    try:
        while True:
            try:
                proxies = await discover_snapshot(docker_client)
                write_snapshot(proxies)
                logger.info("Published %s allowlisted proxy records", len(proxies))
            except Exception as exc:
                logger.warning("Discovery refresh failed (%s)", type(exc).__name__)
            await asyncio.sleep(interval)
    finally:
        docker_client.close()


if __name__ == "__main__":
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO"),
        format="[%(asctime)s] %(levelname)s - %(name)s - %(message)s",
    )
    asyncio.run(run())
