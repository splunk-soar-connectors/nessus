# File: nessusscanner_connector.py
#
# Copyright (c) 2018-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.
#

import json
import re
from urllib.parse import unquote, urlsplit

import httpx2
from soar_sdk.asset import AssetField, BaseAsset
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams


DEFAULT_TIMEOUT = 60
MAX_API_RESPONSE_SIZE = 1024 * 1024
HOST_PATTERN = re.compile(r"[a-zA-Z0-9._-]+|\[[0-9a-fA-F:.]+\]|[0-9a-fA-F:.]+")
MANAGED_HEADERS = {
    "x-apikeys",
    "authorization",
    "proxy-authorization",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "expect",
    "te",
    "trailer",
    "proxy-connection",
}


class Asset(BaseAsset):
    nessus_server: str = AssetField(description="Nessus server IP/hostname")
    verify_server_cert: bool = AssetField(description="Verify server certificate", default=True, required=False)
    listen_port: str = AssetField(description="Port that the Nessus server is listening on", default="8834", required=True)
    access_key: str = AssetField(description="Access Key from user's api screen", sensitive=True)
    secret_key: str = AssetField(description="Secret Key from user's api screen", sensitive=True)

    def connect(self, *, timeout: int = DEFAULT_TIMEOUT, require_verification: bool = False) -> httpx2.Client:
        server = self.nessus_server.strip()
        try:
            port = int(self.listen_port)
            if not (HOST_PATTERN.fullmatch(server) and 1 <= port <= 65535):
                raise ValueError
            if ":" in server and not server.startswith("["):
                server = f"[{server}]"
            url = httpx2.URL(f"https://{server}:{port}/")
        except (ValueError, httpx2.InvalidURL) as exc:
            raise ActionFailure("Configure a Nessus hostname or IP address and a valid port.") from exc

        return httpx2.Client(
            base_url=url,
            headers={"X-ApiKeys": f"accessKey={self.access_key}; secretKey={self.secret_key};"},
            verify=self.verify_server_cert or require_verification,
            follow_redirects=False,
            timeout=httpx2.Timeout(timeout, connect=min(timeout, 10)),
        )


def request_json(client: httpx2.Client, method: str, endpoint: str, *, payload: dict | None = None) -> dict:
    try:
        response = client.request(method, endpoint, json=payload)
        response.raise_for_status()
    except httpx2.HTTPStatusError as exc:
        raise ActionFailure(f"Nessus returned HTTP {exc.response.status_code} for {method} {endpoint}.") from exc
    except (httpx2.RequestError, httpx2.InvalidURL) as exc:
        raise ActionFailure(f"Unable to contact Nessus: {exc}") from exc

    try:
        data = response.json()
        if not isinstance(data, dict):
            raise ValueError
    except ValueError as exc:
        raise ActionFailure(f"Nessus returned an invalid JSON object for {method} {endpoint}.") from exc
    return data


def api_endpoint(endpoint: str) -> httpx2.URL:
    try:
        parts = urlsplit(endpoint)
        path = unquote(parts.path)
        if (
            not path.lstrip("/")
            or parts.scheme
            or parts.netloc
            or parts.fragment
            or endpoint.startswith("//")
            or path.startswith("//")
            or "\\" in path
            or "%" in path
            or any(ord(char) <= 32 or ord(char) == 127 for char in endpoint)
            or any(segment in {".", ".."} for segment in path.split("/"))
        ):
            raise ValueError
        return httpx2.URL(endpoint)
    except (ValueError, httpx2.InvalidURL) as exc:
        raise ActionFailure("Enter a relative Nessus API path such as /scans.") from exc


def api_headers(raw_headers: str | None) -> httpx2.Headers:
    try:
        values = json.loads(raw_headers) if raw_headers else {}
        if not isinstance(values, dict) or not all(isinstance(value, str) for value in values.values()):
            raise ValueError
        headers = httpx2.Headers(values)
    except (TypeError, ValueError) as exc:
        raise ActionFailure("Headers must be a JSON object containing string values.") from exc
    if MANAGED_HEADERS.intersection(headers.keys()):
        raise ActionFailure("Authentication, routing, and framing headers are managed by the connector.")
    return headers


def send_api_request(params: MakeRequestParams, asset: Asset) -> tuple[int, str]:
    endpoint = api_endpoint(params.endpoint)
    headers = api_headers(params.headers)
    if params.query_parameters:
        query = params.query_parameters.strip().removeprefix("?")
        try:
            if query.startswith(("{", "[")):
                query = json.loads(query)
                if not isinstance(query, dict):
                    raise ValueError
            endpoint = endpoint.copy_merge_params(query)
        except (TypeError, ValueError) as exc:
            raise ActionFailure("Query parameters must be a JSON object or a URL query string.") from exc

    timeout = DEFAULT_TIMEOUT if params.timeout is None else params.timeout
    if timeout <= 0:
        raise ActionFailure("Timeout must be greater than zero.")
    if params.body and "content-type" not in headers:
        headers["Content-Type"] = "application/json"
    require_verification = "verify_ssl" in params.model_fields_set and params.verify_ssl

    try:
        with (
            asset.connect(timeout=timeout, require_verification=require_verification) as client,
            client.stream(params.http_method, endpoint, headers=headers, content=params.body) as response,
        ):
            body = bytearray()
            for chunk in response.iter_bytes(chunk_size=65536):
                if len(body) + len(chunk) > MAX_API_RESPONSE_SIZE:
                    raise ActionFailure("Nessus API response exceeds 1 MiB.")
                body.extend(chunk)
            return response.status_code, body.decode(response.encoding or "utf-8", errors="replace")
    except (httpx2.RequestError, httpx2.InvalidURL) as exc:
        raise ActionFailure(f"Unable to contact Nessus: {exc}") from exc
