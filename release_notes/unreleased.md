**Unreleased**

* Migrated Nessus to Splunk SOAR SDK 10. Existing assets and the `list policies` and `scan endpoint` playbook actions retain their configuration keys, action identifiers, inputs, and result paths.
* The `list policies` output declares policy IDs as numeric, matching the Nessus response. `scan endpoint` accepts existing string IDs and numeric IDs passed from `list policies`.
* Added `make request` for Nessus APIs such as scan listing, scan reports, and plugin details. It returns the HTTP status and up to 1 MiB of response text.
* The generated manifest uses the SDK connectivity identifier `test_connectivity` and standard table, asset, and action metadata. It requires SOAR 7.0.0 or later and supports Python 3.13 and 3.15.
