# animus-subject-cveorg-records

CVE Program record subject backend for Animus. The plugin reads configured CVE
ids from the public CVE Services API and exposes canonical CVE JSON 5 records as
Animus subjects.

## Install

```bash
animus plugin install launchapp-dev/animus-subject-cveorg-records --signature-policy strict
```

## Configuration

Required environment:

- `CVEORG_CVES`

Optional environment:

- `CVEORG_API_URL` defaults to `https://cveawg.mitre.org/api/cve`.
- `CVEORG_DETAIL_URL` defaults to `https://www.cve.org/CVERecord`.
- `CVEORG_QUERY` applies a local text query to list calls.
- `CVEORG_LIMIT` caps configured CVE ids between 1 and 500.

## Subject Kind

This plugin serves `cveorg.record` subjects. Subject ids are shaped as:

```text
cveorg.record:CVE-2021-44228
```

The plugin preserves CVE metadata, CNA container fields, CVSS metrics, problem
types, affected products, references, optional ADP containers, service URL,
CVE.org detail URL, and the raw CVE record in `custom`.
