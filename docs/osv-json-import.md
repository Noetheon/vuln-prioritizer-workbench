# OSV-Scanner JSON Import

Use `osv-json` to import an existing [OSV-Scanner JSON report](https://google.github.io/osv-scanner/output/).
Try the [synthetic example](examples/osv-demo.json) in Imports → New import → OSV-Scanner JSON.

## Command line

```sh
vpw import docs/examples/osv-demo.json --project Demo --create-project --input-type osv-json
vpw ci-triage --input-file docs/examples/osv-demo.json --input-type osv-json --output-dir out
```

The first command requires a running Workbench. The second runs offline by default.
For multipart uploads to `POST /api/v1/projects/{project_id}/imports`, set
`input_type=osv-json` and attach the JSON report as `file`.

## Mapping

Each `results[]` item contains `packages[]`. The importer reads the name,
version, ecosystem and optional PURL from `package`. The source path is
metadata only. VPW never opens the referenced lockfile.

Each entry in `vulnerabilities[]` contributes one occurrence per distinct CVE
in `id` and `aliases`. The original ID remains available as `source_id`.
Entries without a CVE produce a warning. A report without any usable CVEs
does not establish that a previous finding was resolved.

The importer reads `fixed` events from [OSV affected ranges](https://ossf.github.io/osv-schema/).
It skips other packages and ecosystems, removes duplicate versions, and
excludes Git commit IDs. Reported fixes can cover several release branches.
Check which version applies to your branch before upgrading.
