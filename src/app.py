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

import time

from pydantic import ConfigDict, ValidationError
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, ActionResult, MakeRequestOutput, OutputField
from soar_sdk.app import App
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger
from soar_sdk.params import MakeRequestParams, Param, Params

from .client import Asset, request_json, send_api_request


app = App(
    name="Nessus",
    app_type="information",
    logo="logo_nessus.svg",
    logo_dark="logo_nessus_dark.svg",
    product_vendor="Tenable",
    product_name="Nessus",
    publisher="Splunk",
    appid="5e5815d7-bedc-410e-bea2-c7df1b44297e",
    fips_compliant=True,
    asset_cls=Asset,
)
logger = getLogger()
SCAN_TEMPLATE = "ab4bacd2-05f6-425c-9d79-3ba3940ad1c24e51e1f403febe40"
SCAN_TIMEOUT = 2 * 60 * 60
POLL_INTERVAL = 30
TERMINAL_FAILURE_STATES = {"aborted", "canceled", "empty", "imported", "stopped"}


@app.test_connectivity()
def test_connectivity(asset: Asset) -> None:
    """Validate the asset configuration using API tokens."""
    logger.progress("Attempting to get a list of users to test connectivity")
    with asset.connect() as client:
        request_json(client, "GET", "users")
    logger.progress("Test Connectivity Passed")


class ListPoliciesOutput(ActionOutput):
    model_config = ConfigDict(extra="allow")

    id: int | None = OutputField(column_name="ID", cef_types=["nessus policy id"], example_values=[4])
    name: str | None = OutputField(column_name="Name", example_values=["Policy for basic network test - Herman"])
    creation_date: int | None = OutputField(column_name="Creation Date", example_values=[1500907246])
    last_modification_date: int | None = OutputField(column_name="Last Modified", example_values=[1500907264])
    description: str | None
    no_target: str | None = OutputField(example_values=["false"])
    owner: str | None = OutputField(example_values=["admin"])
    owner_id: int | None = OutputField(example_values=[2])
    shared: int | None = OutputField(example_values=[1])
    template_uuid: str | None = OutputField(example_values=["731a8e52-3ea6-a291-ec0a-d2ff0619c19d7bd788d6be818b65"])
    user_permissions: int | None = OutputField(example_values=[128])
    visibility: str | None = OutputField(example_values=["shared"])


class ListPoliciesSummary(ActionOutput):
    policy_count: int = OutputField(example_values=[1])


@app.action(
    description="List the available scan policies",
    action_type="investigate",
    read_only=True,
    render_as="table",
    summary_type=ListPoliciesSummary,
)
def list_policies(params: Params, asset: Asset, soar: SOARClient[ListPoliciesSummary]) -> list[ListPoliciesOutput]:
    with asset.connect() as client:
        policies = request_json(client, "GET", "policies/").get("policies") or []
    if not isinstance(policies, list):
        policies = [policies]
    results = [ListPoliciesOutput.model_validate(policy) for policy in policies]
    count = sum(bool(policy.id) for policy in results)
    soar.set_summary(ListPoliciesSummary(policy_count=count))
    soar.set_message(f"Policy count: {count}")
    return results


class ScanEndpointParams(Params):
    model_config = ConfigDict(coerce_numbers_to_str=True)

    target_to_scan: str = Param(description="IP of host to scan", cef_types=["ip", "hostname"])
    # Legacy playbooks can pass the numeric ID returned by list_policies directly.
    policy_id: str = Param(
        description="ID of the scan policy to use",
        primary=True,
        cef_types=["nessus policy id"],
    )


class SeverityItem(ActionOutput):
    model_config = ConfigDict(extra="allow")

    count: int | None = OutputField(example_values=[71])
    severitylevel: int | None = OutputField(example_values=[0])


class SeverityCount(ActionOutput):
    model_config = ConfigDict(extra="allow")

    item: list[SeverityItem] | None


class ScanEndpointOutput(ActionOutput):
    model_config = ConfigDict(extra="allow")

    hostname: str | None = OutputField(column_name="Host Scanned", cef_types=["ip", "host name"], example_values=["172.16.54.130"])
    score: int | None = OutputField(column_name="Host Score", example_values=[14791])
    low: int = OutputField(column_name="Low Vulns", example_values=[2])
    medium: int = OutputField(column_name="Medium Vulns", example_values=[7])
    high: int = OutputField(column_name="High Vulns", example_values=[4])
    critical: int = OutputField(column_name="Critical Vulns", example_values=[1])
    host_id: int | None = OutputField(example_values=[2])
    host_index: int | None = OutputField(example_values=[0])
    info: int | None = OutputField(example_values=[71])
    numchecksconsidered: int | None = OutputField(example_values=[4139])
    progress: str | None = OutputField(example_values=["4139-4139/91296-91296"])
    scanprogresscurrent: int | None = OutputField(example_values=[4139])
    scanprogresstotal: int | None = OutputField(example_values=[4139])
    severity: int | None = OutputField(example_values=[85])
    severitycount: SeverityCount | None
    totalchecksconsidered: int | None = OutputField(example_values=[4139])


class ScanEndpointSummary(ActionOutput):
    total_vulns: int = OutputField(example_values=[14])


@app.action(
    name="scan endpoint",
    description="Scans a host using the selected scan policy ID",
    verbose="This action requires the ID of the scan policy to be used in the scan. Note, the scan may take 10-15 minutes.",
    action_type="investigate",
    read_only=True,
    render_as="table",
    output_class=ScanEndpointOutput,
    summary_type=ScanEndpointSummary,
)
def scan_host(params: ScanEndpointParams, asset: Asset, soar: SOARClient[ScanEndpointSummary]):
    try:
        results = run_scan(params, asset)
    except (ActionFailure, ValidationError) as exc:
        # The SDK's default exception handler omits parameters from failed results.
        return ActionResult(status=False, message=str(exc), param=params.model_dump())
    total = sum(host.low + host.medium + host.high + host.critical for host in results)
    soar.set_summary(ScanEndpointSummary(total_vulns=total))
    soar.set_message(f"Total vulns: {total}")
    return results


def run_scan(params: ScanEndpointParams, asset: Asset) -> list[ScanEndpointOutput]:
    payload = {
        "uuid": SCAN_TEMPLATE,
        "settings": {
            "name": "Scan Launched from Phantom",
            "enabled": "true",
            "scanner_id": "1",
            "policy_id": params.policy_id,
            "text_targets": params.target_to_scan,
            "launch_now": "true",
        },
    }
    logger.progress("Launching scan against %s", params.target_to_scan)
    with asset.connect() as client:
        launched = request_json(client, "POST", "scans", payload=payload)
        try:
            scan_id = int(launched["scan"]["id"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ActionFailure("Nessus did not return a scan ID.") from exc

        deadline = time.monotonic() + SCAN_TIMEOUT
        while True:
            scan = request_json(client, "GET", f"scans/{scan_id}")
            try:
                state = scan["info"]["status"].lower()
            except (AttributeError, KeyError, TypeError) as exc:
                raise ActionFailure("Nessus did not return a scan status.") from exc
            if state == "completed":
                logger.progress("scan completed")
                break
            if state in TERMINAL_FAILURE_STATES:
                raise ActionFailure(f"Nessus scan ended in terminal state '{state}'")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ActionFailure("Timed out waiting for Nessus scan to complete")
            logger.progress("scan still in progress (%s)", state)
            time.sleep(min(POLL_INTERVAL, remaining))

    hosts = scan.get("hosts")
    if not hosts:
        raise ActionFailure("Response is empty. Please check the input parameters.")
    if not isinstance(hosts, list):
        hosts = [hosts]
    return [ScanEndpointOutput.model_validate(host) for host in hosts]


@app.make_request()
def make_request(params: MakeRequestParams, asset: Asset) -> MakeRequestOutput:
    """Send an authenticated HTTP request to a relative path on the configured Nessus server."""
    status, body = send_api_request(params, asset)
    return MakeRequestOutput(status_code=status, response_body=body)


if __name__ == "__main__":
    app.cli()
