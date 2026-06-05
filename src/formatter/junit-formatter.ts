import * as xmlbuilder2 from "xmlbuilder2";
import type { Formatter } from "./formatter";
import type { Vulnerability } from "../parser";

export class JUnitFormatter implements Formatter {
    public write(vulnerabilities: Vulnerability[]): string {
        const totalVulnerabilities = vulnerabilities.length;
        const groupedVulnerabilities = JUnitFormatter.groupVulnerabilities(vulnerabilities);

        const root = {
            testsuites: {
                "@tests": totalVulnerabilities,
                "@errors": totalVulnerabilities,
                "@time": 0,
                "@timestamp": new Date().toISOString(),
                "testsuite": [] as object[],
            },
        };

        for (const [pkg, pkgVulnerabilities] of Object.entries(groupedVulnerabilities)) {
            const suite = {
                "@name": pkg,
                "@tests": pkgVulnerabilities.length,
                "@errors": pkgVulnerabilities.length,
                "@time": 0,
                "testcase": [] as object[],
            };

            for (const v of pkgVulnerabilities) {
                suite.testcase.push({
                    "@name": `${v.name} ${v.vulnerableVersions} (${v.severity})`,
                    "@classname": v.path ?? v.name,
                    "@time": 0,
                    "error": [{ $: v.longDescription }],
                });
            }

            root.testsuites.testsuite.push(suite);
        }

        return xmlbuilder2.create(root).end({
            format: "xml",
            prettyPrint: true,
        });
    }

    private static groupVulnerabilities(vulnerabilities: Vulnerability[]): Record<string, Vulnerability[]> {
        const result: Record<string, Vulnerability[]> = {};

        for (const v of vulnerabilities) {
            result[v.name] ??= [];
            result[v.name]!.push(v);
        }

        return result;
    }
}
