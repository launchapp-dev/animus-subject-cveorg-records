import { describe, expect, it } from "vitest";
import {
  affectedProducts,
  cvePath,
  detailUrl,
  englishDescription,
  labelsFromRecord,
  matchesConfiguredFilters,
  matchesFilters,
  maxCvssScore,
  nativeStatus,
  parseCves,
  parseRecordSubjectId,
  priorityFromRecord,
  problemTypeIds,
  providerShortName,
  recordSubjectId,
  severityFromRecord,
  statusFromRecord,
  subjectFromRecord,
  toIso,
} from "./index";

const config = {
  apiUrl: "https://cveawg.mitre.org/api/cve",
  detailUrl: "https://www.cve.org/CVERecord",
  cves: ["CVE-2021-44228"],
  limit: 100,
};

const record = {
  dataType: "CVE_RECORD",
  dataVersion: "5.1",
  cveMetadata: {
    cveId: "CVE-2021-44228",
    assignerOrgId: "f0158376-9dc2-43b6-827c-5f631a4d8d09",
    assignerShortName: "apache",
    state: "PUBLISHED",
    dateReserved: "2021-11-26T00:00:00.000Z",
    datePublished: "2021-12-10T00:00:00.000Z",
    dateUpdated: "2025-10-21T23:25:23.121Z",
  },
  containers: {
    cna: {
      providerMetadata: { orgId: "f0158376-9dc2-43b6-827c-5f631a4d8d09", shortName: "apache" },
      title: "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP endpoints",
      descriptions: [{ lang: "en", value: "Apache Log4j2 vulnerable to remote code execution." }],
      problemTypes: [{ descriptions: [{ type: "CWE", lang: "en", description: "CWE-502 Deserialization of Untrusted Data", cweId: "CWE-502" }] }],
      affected: [{ vendor: "Apache", product: "Log4j2", versions: [{ version: "2.0-beta9", status: "affected" }] }],
      metrics: [{ cvssV3_1: { version: "3.1", vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", baseScore: 10, baseSeverity: "CRITICAL" } }],
      references: [{ url: "https://logging.apache.org/", tags: ["vendor-advisory"] }],
    },
  },
};

describe("CVE.org record helpers", () => {
  it("parses CVEs and builds paths and ids", () => {
    expect(parseCves("CVE-2021-44228, cve-2023-34362, CVE-2021-44228")).toEqual(["CVE-2021-44228", "CVE-2023-34362"]);
    expect(cvePath("cve-2021-44228")).toBe("/CVE-2021-44228");
    expect(recordSubjectId(record)).toBe("cveorg.record:CVE-2021-44228");
    expect(parseRecordSubjectId("cveorg.record:cve-2021-44228")).toBe("CVE-2021-44228");
  });

  it("maps records to subjects", () => {
    const subject = subjectFromRecord(config, record);
    expect(subject.id).toBe("cveorg.record:CVE-2021-44228");
    expect(subject.kind).toBe("cveorg.record");
    expect(subject.status).toBe("ready");
    expect(subject.native_status).toBe("PUBLISHED");
    expect(subject.priority).toBe(5);
    expect(subject.assignee).toBe("apache");
    expect(subject.custom?.max_cvss_score).toBe(10);
  });

  it("extracts metadata, severity, labels, and URLs", () => {
    expect(englishDescription(record)).toBe("Apache Log4j2 vulnerable to remote code execution.");
    expect(problemTypeIds(record)).toEqual(["CWE-502"]);
    expect(affectedProducts(record)).toEqual(["Apache/Log4j2"]);
    expect(providerShortName(record)).toBe("apache");
    expect(maxCvssScore(record)).toBe(10);
    expect(severityFromRecord(record)).toBe("CRITICAL");
    expect(labelsFromRecord(record)).toEqual(["cve", "cveorg", "PUBLISHED", "severity:CRITICAL", "CVE-2021-44228", "provider:apache", "CWE-502"]);
    expect(detailUrl(config, record)).toBe("https://www.cve.org/CVERecord?id=CVE-2021-44228");
  });

  it("maps statuses and priorities", () => {
    expect(nativeStatus(record)).toBe("PUBLISHED");
    expect(statusFromRecord(record)).toBe("ready");
    expect(priorityFromRecord(record)).toBe(5);
    expect(statusFromRecord({ ...record, cveMetadata: { ...record.cveMetadata, state: "REJECTED" } })).toBe("cancelled");
    expect(statusFromRecord({ ...record, cveMetadata: { ...record.cveMetadata, state: "RESERVED" } })).toBe("in-progress");
  });

  it("filters by query and list params", () => {
    expect(matchesConfiguredFilters(config, record)).toBe(true);
    expect(matchesConfiguredFilters({ ...config, query: "log4j" }, record)).toBe(true);
    expect(matchesConfiguredFilters({ ...config, query: "postgres" }, record)).toBe(false);
    expect(matchesFilters(config, record, { status: ["ready"] })).toBe(true);
    expect(matchesFilters(config, record, { labels_all: ["CVE-2021-44228", "CWE-502"] })).toBe(true);
  });

  it("normalizes timestamps", () => {
    expect(toIso("2021-12-10T00:00:00.000Z")).toBe("2021-12-10T00:00:00.000Z");
    expect(toIso(undefined)).toBeUndefined();
  });
});
