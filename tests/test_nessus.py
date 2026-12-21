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
from unittest.mock import Mock

import httpx2
import pytest
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams, Params

from src.app import ScanEndpointParams, app
from src.client import Asset, send_api_request


@pytest.fixture
def asset():
    return Asset(nessus_server="nessus.example", access_key="fixture-access", secret_key="fixture-secret")  # pragma: allowlist secret


def test_numeric_policy_id_chains_into_scan(monkeypatch, asset):
    requests = []

    def handle(request):
        requests.append(request)
        if request.url.path == "/policies/":
            return httpx2.Response(200, json={"policies": [{"id": 4, "name": "Example", "vendor_field": "kept"}]})
        if request.method == "POST":
            assert json.loads(request.content)["settings"]["policy_id"] == "4"
            return httpx2.Response(200, json={"scan": {"id": 38}})
        return httpx2.Response(
            200,
            json={
                "info": {"status": "completed"},
                "hosts": {
                    "hostname": "test.example",
                    "low": 2,
                    "medium": 7,
                    "high": 4,
                    "critical": 1,
                    "info": 71,
                    "severitycount": {"item": [{"count": 71, "severitylevel": 0}]},
                },
            },
        )

    monkeypatch.setattr(
        Asset, "connect", lambda self: httpx2.Client(base_url="https://nessus.example:8834", transport=httpx2.MockTransport(handle))
    )
    policies_soar = Mock()
    scan_soar = Mock()
    policies = app.get_actions()["list_policies"].__wrapped__(Params(), asset, policies_soar)
    assert policies[0].id == 4
    assert policies[0].model_dump()["vendor_field"] == "kept"
    assert policies_soar.set_summary.call_args.args[0].policy_count == 1

    params = ScanEndpointParams(policy_id=policies[0].id, target_to_scan="test.example")
    results = app.get_actions()["scan_host"].__wrapped__(params, asset, scan_soar)
    assert results[0].severitycount.item[0].severitylevel == 0
    assert scan_soar.set_summary.call_args.args[0].total_vulns == 14
    assert [request.url.path for request in requests] == ["/policies/", "/scans", "/scans/38"]


@pytest.mark.parametrize(
    "endpoint", ["https://other.example/scans", "//other.example/scans", "///other.example", "/%2Fother.example", "/../scans"]
)
def test_make_request_rejects_nonlocal_path(monkeypatch, asset, endpoint):
    connect = Mock()
    monkeypatch.setattr(Asset, "connect", connect)
    with pytest.raises(ActionFailure, match="relative Nessus API path"):
        send_api_request(MakeRequestParams(http_method="GET", endpoint=endpoint), asset)
    connect.assert_not_called()


def test_make_request_blocks_credentials_override(monkeypatch, asset):
    connect = Mock()
    monkeypatch.setattr(Asset, "connect", connect)
    headers = '{"x-APIkeys":"ignored"}'  # pragma: allowlist secret
    with pytest.raises(ActionFailure, match="managed by the connector"):
        send_api_request(MakeRequestParams(http_method="GET", endpoint="/scans", headers=headers), asset)
    connect.assert_not_called()


def test_make_request_returns_redirect_without_following_it(monkeypatch, asset):
    connect = Asset.connect
    calls = []

    def handle(request):
        calls.append(request)
        assert request.url.host == "nessus.example"
        assert request.url.params["history_id"] == "2"
        assert request.headers["X-ApiKeys"] == "accessKey=fixture-access; secretKey=fixture-secret;"  # pragma: allowlist secret
        return httpx2.Response(302, headers={"Location": "https://other.example/scans"}, text="redirect")

    def connect_with_transport(self, **kwargs):
        client = connect(self, **kwargs)
        client._transport = httpx2.MockTransport(handle)
        return client

    monkeypatch.setattr(Asset, "connect", connect_with_transport)
    status, body = send_api_request(MakeRequestParams(http_method="GET", endpoint="/scans/1", query_parameters="history_id=2"), asset)
    assert (status, body) == (302, "redirect")
    assert len(calls) == 1


def test_failed_scan_preserves_parameter_datapaths(monkeypatch, asset):
    transport = httpx2.MockTransport(lambda request: httpx2.Response(404))
    monkeypatch.setattr(Asset, "connect", lambda self: httpx2.Client(base_url="https://nessus.example", transport=transport))
    params = ScanEndpointParams(policy_id="999", target_to_scan="test.example")
    result = app.get_actions()["scan_host"].__wrapped__(params, asset, Mock())
    assert not result.get_status()
    assert result.get_param() == {"policy_id": "999", "target_to_scan": "test.example"}
