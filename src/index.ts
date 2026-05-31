import { definePlugin, PluginKind, type Subject, type SubjectBackend, type SubjectListParams, type SubjectStatus } from "@launchapp-dev/animus-plugin-sdk";

const NAME = "animus-subject-cveorg-records";
const VERSION = "0.1.0";
const SUBJECT_KIND = "cveorg.record";
const DEFAULT_API_URL = "https://cveawg.mitre.org/api/cve";
const DEFAULT_DETAIL_URL = "https://www.cve.org/CVERecord";

interface Config {
  apiUrl: string;
  detailUrl: string;
  cves: string[];
  query?: string;
  limit: number;
}

interface ProviderMetadata {
  orgId?: string;
  shortName?: string;
  dateUpdated?: string;
}

interface CveMetadata {
  cveId?: string;
  assignerOrgId?: string;
  assignerShortName?: string;
  requesterUserId?: string;
  serial?: number;
  state?: string;
  dateReserved?: string;
  datePublished?: string;
  dateUpdated?: string;
  dateRejected?: string;
}

interface LangValue {
  lang?: string;
  value?: string;
}

interface ProblemTypeDescription {
  type?: string;
  lang?: string;
  description?: string;
  cweId?: string;
}

interface ProblemType {
  descriptions?: ProblemTypeDescription[];
}

interface AffectedProduct {
  vendor?: string;
  product?: string;
  collectionURL?: string;
  packageName?: string;
  versions?: unknown[];
  defaultStatus?: string;
}

interface Reference {
  url?: string;
  name?: string;
  tags?: string[];
}

interface Metric {
  cvssV4_0?: CvssData;
  cvssV3_1?: CvssData;
  cvssV3_0?: CvssData;
  cvssV2_0?: CvssData;
  other?: unknown;
}

interface CvssData {
  version?: string;
  vectorString?: string;
  baseScore?: number;
  baseSeverity?: string;
}

interface CnaContainer {
  providerMetadata?: ProviderMetadata;
  title?: string;
  descriptions?: LangValue[];
  problemTypes?: ProblemType[];
  affected?: AffectedProduct[];
  references?: Reference[];
  impacts?: unknown[];
  metrics?: Metric[];
  configurations?: unknown[];
  workarounds?: LangValue[];
  solutions?: LangValue[];
  exploits?: LangValue[];
  timeline?: unknown[];
  credits?: unknown[];
  source?: unknown;
  tags?: string[];
  rejectedReasons?: LangValue[];
}

interface Containers {
  cna?: CnaContainer;
  adp?: unknown[];
}

interface CveRecord {
  dataType?: string;
  dataVersion?: string;
  cveMetadata?: CveMetadata;
  containers?: Containers;
}

function optionalEnv(name: string): string | undefined {
  const raw = process.env[name]?.trim();
  return raw === "" ? undefined : raw;
}

function normalizeBaseUrl(raw: string | undefined, fallback: string): string {
  return (raw ?? fallback).replace(/\/+$/, "");
}

function readPositiveInt(raw: string | undefined, fallback: number, max: number): number {
  if (!raw) return fallback;
  const value = Number.parseInt(raw, 10);
  if (!Number.isFinite(value) || value < 1) return fallback;
  return Math.min(value, max);
}

function parseCves(raw: string | undefined): string[] {
  const cves = (raw ?? "")
    .split(",")
    .map((part) => part.trim().toUpperCase())
    .filter(Boolean);
  if (cves.length === 0) throw new Error("CVEORG_CVES is required");
  return [...new Set(cves)];
}

function readConfig(): Config {
  return {
    apiUrl: normalizeBaseUrl(optionalEnv("CVEORG_API_URL"), DEFAULT_API_URL),
    detailUrl: normalizeBaseUrl(optionalEnv("CVEORG_DETAIL_URL"), DEFAULT_DETAIL_URL),
    cves: parseCves(optionalEnv("CVEORG_CVES")),
    query: optionalEnv("CVEORG_QUERY"),
    limit: readPositiveInt(optionalEnv("CVEORG_LIMIT"), 100, 500),
  };
}

function cvePath(cve: string): string {
  return `/${encodeURIComponent(cve.toUpperCase())}`;
}

function recordSubjectId(record: CveRecord): string {
  const cveId = record.cveMetadata?.cveId?.trim().toUpperCase();
  if (!cveId) throw new Error("CVE record is missing cveMetadata.cveId");
  return `${SUBJECT_KIND}:${cveId}`;
}

function parseRecordSubjectId(id: string): string {
  if (!id.startsWith(`${SUBJECT_KIND}:`)) {
    if (id.trim()) return id.trim().toUpperCase();
    throw new Error(`expected id '${SUBJECT_KIND}:<cve-id>', got '${id}'`);
  }
  const cve = id.slice(`${SUBJECT_KIND}:`.length).trim().toUpperCase();
  if (!cve) throw new Error(`expected id '${SUBJECT_KIND}:<cve-id>', got '${id}'`);
  return cve;
}

function toIso(value: string | null | undefined): string | undefined {
  if (!value) return undefined;
  const millis = Date.parse(value);
  return Number.isFinite(millis) ? new Date(millis).toISOString() : undefined;
}

function englishValue(values: LangValue[] | undefined): string | undefined {
  return values?.find((entry) => entry.lang === "en")?.value ?? values?.[0]?.value;
}

function englishDescription(record: CveRecord): string | undefined {
  return englishValue(record.containers?.cna?.descriptions);
}

function rejectionReason(record: CveRecord): string | undefined {
  return englishValue(record.containers?.cna?.rejectedReasons);
}

function problemTypeIds(record: CveRecord): string[] {
  const ids = new Set<string>();
  for (const problemType of record.containers?.cna?.problemTypes ?? []) {
    for (const description of problemType.descriptions ?? []) {
      if (description.cweId) ids.add(description.cweId);
      else if (description.description) ids.add(description.description);
    }
  }
  return [...ids];
}

function affectedProducts(record: CveRecord): string[] {
  const values = new Set<string>();
  for (const affected of record.containers?.cna?.affected ?? []) {
    const vendor = affected.vendor ?? "unknown";
    const product = affected.product ?? affected.packageName;
    if (product) values.add(`${vendor}/${product}`);
  }
  return [...values];
}

function allCvss(record: CveRecord): CvssData[] {
  const metrics = record.containers?.cna?.metrics ?? [];
  return metrics.flatMap((metric) => [metric.cvssV4_0, metric.cvssV3_1, metric.cvssV3_0, metric.cvssV2_0]).filter((metric): metric is CvssData => Boolean(metric));
}

function maxCvssScore(record: CveRecord): number {
  return Math.max(0, ...allCvss(record).map((metric) => metric.baseScore ?? 0));
}

function severityFromRecord(record: CveRecord): string {
  const metric = allCvss(record).sort((a, b) => (b.baseScore ?? 0) - (a.baseScore ?? 0))[0];
  return (metric?.baseSeverity ?? "UNKNOWN").toUpperCase();
}

function nativeStatus(record: CveRecord): string {
  return record.cveMetadata?.state ?? "unknown";
}

function isRejected(record: CveRecord): boolean {
  return nativeStatus(record).toLowerCase() === "rejected";
}

function statusFromRecord(record: CveRecord): SubjectStatus {
  if (isRejected(record)) return "cancelled";
  if (nativeStatus(record).toLowerCase() !== "published") return "in-progress";
  return "ready";
}

function priorityFromRecord(record: CveRecord): number {
  if (isRejected(record)) return 1;
  const score = maxCvssScore(record);
  if (score >= 9) return 5;
  if (score >= 7) return 4;
  if (score >= 4) return 3;
  return 2;
}

function providerShortName(record: CveRecord): string | undefined {
  return record.containers?.cna?.providerMetadata?.shortName ?? record.cveMetadata?.assignerShortName;
}

function labelsFromRecord(record: CveRecord): string[] {
  const labels = new Set<string>(["cve", "cveorg", nativeStatus(record), `severity:${severityFromRecord(record)}`]);
  const cveId = record.cveMetadata?.cveId;
  const provider = providerShortName(record);
  if (cveId) labels.add(cveId);
  if (provider) labels.add(`provider:${provider}`);
  for (const problemType of problemTypeIds(record)) labels.add(problemType);
  for (const tag of record.containers?.cna?.tags ?? []) labels.add(`tag:${tag}`);
  return [...labels];
}

function detailUrl(config: Config, record: CveRecord): string {
  const params = new URLSearchParams({ id: record.cveMetadata?.cveId ?? "" });
  return `${config.detailUrl}?${params.toString()}`;
}

function subjectTitle(record: CveRecord): string {
  const cveId = record.cveMetadata?.cveId ?? "unknown-cve";
  return record.containers?.cna?.title ?? `CVE Program record ${cveId}`;
}

function subjectFromRecord(config: Config, record: CveRecord, fetchedAt = new Date().toISOString()): Subject {
  const metadata = record.cveMetadata ?? {};
  const cveId = metadata.cveId ?? "unknown-cve";
  const timestamp = toIso(metadata.dateUpdated) ?? toIso(metadata.datePublished) ?? toIso(metadata.dateReserved) ?? fetchedAt;
  const description = rejectionReason(record) ?? englishDescription(record) ?? `CVE Program record for ${cveId}`;
  return {
    id: recordSubjectId(record),
    kind: SUBJECT_KIND,
    title: subjectTitle(record),
    description,
    status: statusFromRecord(record),
    created_at: toIso(metadata.datePublished) ?? toIso(metadata.dateReserved) ?? timestamp,
    updated_at: timestamp,
    labels: labelsFromRecord(record),
    assignee: providerShortName(record),
    url: detailUrl(config, record),
    native_status: nativeStatus(record),
    priority: priorityFromRecord(record),
    custom: {
      cve_id: cveId,
      state: metadata.state,
      assigner_org_id: metadata.assignerOrgId,
      assigner_short_name: metadata.assignerShortName,
      provider_org_id: record.containers?.cna?.providerMetadata?.orgId,
      provider_short_name: providerShortName(record),
      data_type: record.dataType,
      data_version: record.dataVersion,
      serial: metadata.serial,
      date_reserved: metadata.dateReserved,
      date_published: metadata.datePublished,
      date_updated: metadata.dateUpdated,
      title: record.containers?.cna?.title,
      severity: severityFromRecord(record),
      max_cvss_score: maxCvssScore(record),
      problem_types: problemTypeIds(record),
      affected_products: affectedProducts(record),
      affected: record.containers?.cna?.affected,
      descriptions: record.containers?.cna?.descriptions,
      metrics: record.containers?.cna?.metrics,
      references: record.containers?.cna?.references,
      impacts: record.containers?.cna?.impacts,
      configurations: record.containers?.cna?.configurations,
      workarounds: record.containers?.cna?.workarounds,
      solutions: record.containers?.cna?.solutions,
      exploits: record.containers?.cna?.exploits,
      adp: record.containers?.adp,
      api_url: `${config.apiUrl}${cvePath(cveId)}`,
      detail_url: detailUrl(config, record),
      raw: record,
    },
  };
}

function matchesConfiguredFilters(config: Config, record: CveRecord): boolean {
  if (!config.query) return true;
  const needle = config.query.toLowerCase();
  const haystack = [
    record.cveMetadata?.cveId,
    record.cveMetadata?.state,
    record.cveMetadata?.assignerShortName,
    providerShortName(record),
    record.containers?.cna?.title,
    englishDescription(record),
    rejectionReason(record),
    severityFromRecord(record),
    ...problemTypeIds(record),
    ...affectedProducts(record),
    ...(record.containers?.cna?.references ?? []).map((reference) => `${reference.name ?? ""} ${reference.url ?? ""} ${(reference.tags ?? []).join(" ")}`),
  ].join(" ").toLowerCase();
  return haystack.includes(needle);
}

function matchesFilters(config: Config, record: CveRecord, params: SubjectListParams): boolean {
  if (!matchesConfiguredFilters(config, record)) return false;
  const subject = subjectFromRecord(config, record);
  if (params.status && params.status.length > 0 && !params.status.includes(subject.status)) return false;
  if (params.assignee && params.assignee.length > 0 && (!subject.assignee || !params.assignee.includes(subject.assignee))) return false;
  const labels = new Set(subject.labels ?? []);
  if (params.labels_all && !params.labels_all.every((label) => labels.has(label))) return false;
  if (params.labels_any && params.labels_any.length > 0 && !params.labels_any.some((label) => labels.has(label))) return false;
  if (params.updated_since && new Date(subject.updated_at) < new Date(params.updated_since)) return false;
  return true;
}

class CveOrgRecordsClient {
  constructor(private readonly config: Config) {}

  async requestJson<T>(cve: string): Promise<T> {
    const response = await fetch(`${this.config.apiUrl}${cvePath(cve)}`, {
      headers: {
        Accept: "application/json",
        "User-Agent": `${NAME}/${VERSION} (https://github.com/launchapp-dev/${NAME})`,
      },
    });
    const text = await response.text();
    if (!response.ok) throw new Error(`CVE Services API ${response.status} ${response.statusText}: ${text.slice(0, 500)}`);
    return JSON.parse(text) as T;
  }

  async get(cve: string): Promise<CveRecord> {
    const record = await this.requestJson<CveRecord>(cve);
    if (record.cveMetadata?.cveId?.toUpperCase() !== cve.toUpperCase()) throw new Error(`CVE record not found: ${cve}`);
    return record;
  }

  async list(): Promise<CveRecord[]> {
    const records: CveRecord[] = [];
    for (const cve of this.config.cves.slice(0, this.config.limit)) {
      records.push(await this.get(cve));
    }
    return records;
  }
}

function buildBackend(): SubjectBackend {
  let cached: { client: CveOrgRecordsClient; config: Config } | null = null;
  const runtime = (): { client: CveOrgRecordsClient; config: Config } => {
    if (!cached) {
      const config = readConfig();
      cached = { client: new CveOrgRecordsClient(config), config };
    }
    return cached;
  };
  return {
    async list(params) {
      const { client, config } = runtime();
      const records = await client.list();
      return {
        subjects: records.filter((record) => matchesFilters(config, record, params)).map((record) => subjectFromRecord(config, record)),
        next_cursor: null,
        fetched_at: new Date().toISOString(),
      };
    },
    async get(params) {
      const { client, config } = runtime();
      return subjectFromRecord(config, await client.get(parseRecordSubjectId(params.id)));
    },
    schema() {
      return {
        kinds: [SUBJECT_KIND],
        status_values: ["ready", "in-progress", "cancelled"],
        supports_watch: false,
        supports_create: false,
        supports_pagination: false,
        native_status_values: ["PUBLISHED", "RESERVED", "REJECTED", "unknown"],
        status_dispatch_hints: [
          { native_status: "PUBLISHED", status: "ready" },
          { native_status: "RESERVED", status: "in-progress" },
          { native_status: "REJECTED", status: "cancelled" },
        ],
        custom_fields: ["cve_id", "state", "assigner_org_id", "assigner_short_name", "provider_org_id", "provider_short_name", "data_type", "data_version", "serial", "date_reserved", "date_published", "date_updated", "title", "severity", "max_cvss_score", "problem_types", "affected_products", "affected", "descriptions", "metrics", "references", "impacts", "configurations", "workarounds", "solutions", "exploits", "adp", "api_url", "detail_url", "raw"],
      };
    },
    async health() {
      try {
        const { client } = runtime();
        await client.list();
        return { status: "healthy", uptime_ms: null, memory_usage_bytes: null, last_error: null };
      } catch (err) {
        return { status: "unhealthy", uptime_ms: null, memory_usage_bytes: null, last_error: String(err) };
      }
    },
  };
}

export { CveOrgRecordsClient, affectedProducts, allCvss, cvePath, detailUrl, englishDescription, labelsFromRecord, matchesConfiguredFilters, matchesFilters, maxCvssScore, nativeStatus, parseCves, parseRecordSubjectId, priorityFromRecord, problemTypeIds, providerShortName, recordSubjectId, severityFromRecord, statusFromRecord, subjectFromRecord, toIso };

const plugin = definePlugin({
  kind: PluginKind.SubjectBackend,
  name: NAME,
  version: VERSION,
  description: "CVE Program record subject backend plugin for Animus",
  subject_kinds: [SUBJECT_KIND],
  env_required: [
    { name: "CVEORG_CVES", description: "Comma-separated CVE ids to query, for example CVE-2021-44228,CVE-2023-34362.", required: true },
    { name: "CVEORG_API_URL", description: `Optional CVE Services API URL. Defaults to ${DEFAULT_API_URL}.`, required: false },
    { name: "CVEORG_DETAIL_URL", description: `Optional CVE.org detail URL base. Defaults to ${DEFAULT_DETAIL_URL}.`, required: false },
    { name: "CVEORG_QUERY", description: "Optional local text query applied to list calls.", required: false },
    { name: "CVEORG_LIMIT", description: "Optional list page size from 1 to 500. Defaults to 100.", required: false },
  ],
  impl: buildBackend(),
});

function isDirectRun(): boolean {
  const entry = process.argv[1] ?? "";
  return entry.endsWith("index.cjs") || entry.endsWith("index.js") || entry.endsWith(NAME);
}

if (isDirectRun()) {
  plugin.run().catch((err) => {
    process.stderr.write(`[${NAME}] fatal: ${String(err)}\n`);
    process.exit(1);
  });
}
