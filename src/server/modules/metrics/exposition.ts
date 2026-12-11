/**
 * Prometheus text exposition format, version 0.0.4.
 *
 * Written by hand rather than with a client library: the format is a few
 * lines of escaping, and the metrics endpoint builds every family fresh from
 * queries on each (cached) scrape, so a registry of live collectors would not
 * fit anyway.
 *
 * Kept free of imports, `server-only` included, so the unit test can load it
 * with `node --experimental-strip-types`.
 */

export const EXPOSITION_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8";

export type MetricType = "gauge" | "counter";

export interface Sample {
  labels?: Record<string, string>;
  value: number;
}

export interface MetricFamily {
  name: string;
  help: string;
  type: MetricType;
  samples: Sample[];
}

const METRIC_NAME = /^[a-zA-Z_:][a-zA-Z0-9_:]*$/;
const LABEL_NAME = /^[a-zA-Z_][a-zA-Z0-9_]*$/;

/** Backslash, double quote and line feed are the only escapes in a label value. */
export function escapeLabelValue(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n");
}

/** HELP text escapes backslash and line feed, but not quotes. */
export function escapeHelp(text: string): string {
  return text.replace(/\\/g, "\\\\").replace(/\n/g, "\\n");
}

export function formatValue(value: number): string {
  if (Number.isNaN(value)) return "NaN";
  if (value === Infinity) return "+Inf";
  if (value === -Infinity) return "-Inf";
  return String(value);
}

function formatLabels(labels: Record<string, string> | undefined): string {
  if (!labels) return "";
  const pairs = Object.entries(labels);
  if (pairs.length === 0) return "";
  return `{${pairs
    .map(([name, value]) => {
      if (!LABEL_NAME.test(name) || name.startsWith("__")) {
        throw new Error(`invalid label name: ${name}`);
      }
      return `${name}="${escapeLabelValue(value)}"`;
    })
    .join(",")}}`;
}

/**
 * Renders families in the order given. A family with no samples still gets its
 * HELP and TYPE lines, which is valid and tells the scraper the metric exists.
 * Invalid or duplicate names throw: they are programming errors, not data.
 */
export function renderExposition(families: MetricFamily[]): string {
  const seen = new Set<string>();
  const lines: string[] = [];
  for (const family of families) {
    if (!METRIC_NAME.test(family.name)) throw new Error(`invalid metric name: ${family.name}`);
    if (seen.has(family.name)) throw new Error(`duplicate metric family: ${family.name}`);
    seen.add(family.name);

    lines.push(`# HELP ${family.name} ${escapeHelp(family.help)}`);
    lines.push(`# TYPE ${family.name} ${family.type}`);
    for (const sample of family.samples) {
      lines.push(`${family.name}${formatLabels(sample.labels)} ${formatValue(sample.value)}`);
    }
  }
  // The format requires the last line to end with a line feed.
  return lines.length ? `${lines.join("\n")}\n` : "";
}

/** Shorthand for the common single-sample family. */
export function gauge(name: string, help: string, value: number, labels?: Record<string, string>): MetricFamily {
  return { name, help, type: "gauge", samples: [{ labels, value }] };
}
