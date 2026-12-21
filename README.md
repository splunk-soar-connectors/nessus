# Nessus

Publisher: Splunk <br>
Connector Version: 2.2.5 <br>
Product Vendor: Tenable <br>
Product Name: Nessus <br>
Minimum Product Version: 7.0.0

This app integrates with Tenable's Nessus scanner to provide endpoint-based investigative actions

Playbooks using the Nessus scanner can use the list policies first which will render a widget in
mission control of the available policies.

## Nessus Ports Requirements (Based on Standard Guidelines of [IANA ORG](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml) )

- Nessus(service) TCP(transport protocol) - 1241
- Nessus(service) UDP(transport protocol) - 1241

## Make request

Use a relative path on the configured Nessus server, such as `/scans` to list scans or
`/plugins/plugin/{id}` to view a plugin. The action uses the asset's API keys and returns
the HTTP status and response text. Check the API reference at `https://<nessus-host>:<port>/api#/overview`
for endpoint availability and required permissions.

### Configuration variables

This table lists the configuration variables required to operate Nessus. These variables are specified when configuring a Nessus asset in Splunk SOAR.

VARIABLE | REQUIRED | TYPE | DESCRIPTION
-------- | -------- | ---- | -----------
**nessus_server** | required | string | Nessus server IP/hostname |
**verify_server_cert** | optional | boolean | Verify server certificate |
**listen_port** | required | string | Port that the Nessus server is listening on |
**access_key** | required | password | Access Key from user's api screen |
**secret_key** | required | password | Secret Key from user's api screen |

### Supported Actions

[test connectivity](#action-test-connectivity) - Validate the asset configuration using API tokens. <br>
[list policies](#action-list-policies) - List the available scan policies <br>
[scan endpoint](#action-scan-endpoint) - Scans a host using the selected scan policy ID <br>
[make request](#action-make-request) - Send an authenticated HTTP request to a relative path on the configured Nessus server.

## action: 'test connectivity'

Validate the asset configuration using API tokens.

Type: **test** <br>
Read only: **True**

Basic test for app.

#### Action Parameters

No parameters are required for this action

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'list policies'

List the available scan policies

Type: **investigate** <br>
Read only: **True**

#### Action Parameters

No parameters are required for this action

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.data.\*.id | numeric | `nessus policy id` | 4 |
action_result.data.\*.name | string | | Policy for basic network test - Herman |
action_result.data.\*.creation_date | numeric | | 1500907246 |
action_result.data.\*.last_modification_date | numeric | | 1500907264 |
action_result.data.\*.description | string | | |
action_result.data.\*.no_target | string | | false |
action_result.data.\*.owner | string | | admin |
action_result.data.\*.owner_id | numeric | | 2 |
action_result.data.\*.shared | numeric | | 1 |
action_result.data.\*.template_uuid | string | | 731a8e52-3ea6-a291-ec0a-d2ff0619c19d7bd788d6be818b65 |
action_result.data.\*.user_permissions | numeric | | 128 |
action_result.data.\*.visibility | string | | shared |
action_result.summary.policy_count | numeric | | 1 |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'scan endpoint'

Scans a host using the selected scan policy ID

Type: **investigate** <br>
Read only: **True**

This action requires the ID of the scan policy to be used in the scan. Note, the scan may take 10-15 minutes.

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**target_to_scan** | required | IP of host to scan | string | `ip` `hostname` |
**policy_id** | required | ID of the scan policy to use | string | `nessus policy id` |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.target_to_scan | string | `ip` `hostname` | |
action_result.parameter.policy_id | string | `nessus policy id` | |
action_result.data.\*.hostname | string | `ip` `host name` | 172.16.54.130 |
action_result.data.\*.score | numeric | | 14791 |
action_result.data.\*.low | numeric | | 2 |
action_result.data.\*.medium | numeric | | 7 |
action_result.data.\*.high | numeric | | 4 |
action_result.data.\*.critical | numeric | | 1 |
action_result.data.\*.host_id | numeric | | 2 |
action_result.data.\*.host_index | numeric | | 0 |
action_result.data.\*.info | numeric | | 71 |
action_result.data.\*.numchecksconsidered | numeric | | 4139 |
action_result.data.\*.progress | string | | 4139-4139/91296-91296 |
action_result.data.\*.scanprogresscurrent | numeric | | 4139 |
action_result.data.\*.scanprogresstotal | numeric | | 4139 |
action_result.data.\*.severity | numeric | | 85 |
action_result.data.\*.severitycount.item.\*.count | numeric | | 71 |
action_result.data.\*.severitycount.item.\*.severitylevel | numeric | | 0 |
action_result.data.\*.totalchecksconsidered | numeric | | 4139 |
action_result.summary.total_vulns | numeric | | 14 |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'make request'

Send an authenticated HTTP request to a relative path on the configured Nessus server.

Type: **generic** <br>
Read only: **False**

'make request' action for the app. Used to handle arbitrary HTTP requests with the app's asset

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**http_method** | required | The HTTP method to use for the request. | string | |
**endpoint** | required | The endpoint to send the request to. | string | |
**headers** | optional | The headers to send with the request (JSON object). An example is {'Content-Type': 'application/json'} | string | |
**query_parameters** | optional | Parameters to append to the URL (JSON object or query string). An example is ?key=value&key2=value2 | string | |
**body** | optional | The body to send with the request (JSON object). An example is {'key': 'value', 'key2': 'value2'} | string | |
**timeout** | optional | The timeout for the request in seconds. | numeric | |
**verify_ssl** | optional | Whether to verify the SSL certificate. Default is True. | boolean | |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.http_method | string | | |
action_result.parameter.endpoint | string | | |
action_result.parameter.headers | string | | |
action_result.parameter.query_parameters | string | | |
action_result.parameter.body | string | | |
action_result.parameter.timeout | numeric | | |
action_result.parameter.verify_ssl | boolean | | |
action_result.data.\*.status_code | numeric | | 200 404 500 |
action_result.data.\*.response_body | string | | {"key": "value"} |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

______________________________________________________________________

Auto-generated Splunk SOAR Connector documentation.

Copyright 2026 Splunk Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and limitations under the License.
