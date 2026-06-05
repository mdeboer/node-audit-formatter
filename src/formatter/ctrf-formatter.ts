import type { Formatter } from "./formatter";
import type { Vulnerability } from "../parser";

/**
 * Common Test Report Format formatter.
 *
 * @see https://ctrf.io/
 */
export class CtrfFormatter implements Formatter {
    public write(vulnerabilities: Vulnerability[]): string {
        const now = Date.now();

        const report = {
            reportFormat: "CTRF",
            specVersion: "0.0.0",
            results: {
                tool: {
                    name: process.env.node_package_name ?? "node-audit-formatter",
                    version: process.env.node_package_version,
                },
                summary: {
                    tests: vulnerabilities.length,
                    passed: 0,
                    failed: vulnerabilities.length,
                    pending: 0,
                    skipped: 0,
                    other: 0,
                    start: now,
                    stop: now,
                },
                tests: [] as object[],
            },
        };

        for (const v of vulnerabilities) {
            const test: Record<string, unknown> = {
                name: `${v.name} ${v.vulnerableVersions} (${v.severity})`,
                status: "failed",
                type: "audit",
                trace: v.longDescription,
                duration: 0,
                suite: (v.path ?? v.name).split(">"),
                extra: {
                    id: v.id,
                    path: v.path,
                    vulnerableVersions: v.vulnerableVersions,
                    patchedVersions: v.patchedVersions,
                    url: v.url,
                    severity: v.severity,
                    cvss: v.cvss,
                },
            };

            report.results.tests.push(test);
        }

        return JSON.stringify(report, null, 2);
    }
}
