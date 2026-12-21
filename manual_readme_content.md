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
