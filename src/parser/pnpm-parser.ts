import { Parser, ParserError, type Vulnerability } from ".";
import { P, match } from "ts-pattern";

export class PnpmParser extends Parser {
    public async parse(input: ReadableStream<Uint8Array>): Promise<Vulnerability[]> {
        const json = await input.json();

        const report = match(json)
            .with(
                {
                    advisories: P.record(P.string, {
                        findings: P.array({
                            version: P.string,
                            paths: P.array(P.string),
                        }),
                        id: P.union(P.string, P.number).optional(),
                        overview: P.string.optional(),
                        title: P.string,
                        severity: P.string,
                        module_name: P.string,
                        cvss: P.optional({
                            score: P.number,
                            vectorString: P.union(P.string, P.nullish),
                        }),
                        vulnerable_versions: P.string,
                        patched_versions: P.string.optional(),
                        url: P.string.optional(),
                    }).select(),
                },
                (advisories) => advisories,
            )
            .otherwise(() => {
                throw new ParserError("Invalid audit report format.");
            });

        const result: Vulnerability[] = [];

        for (const advisory of Object.values(report)) {
            const vulnerability: Vulnerability = {
                id: advisory.id,
                name: advisory.module_name,
                path: advisory.findings[0]?.paths[0] ?? undefined,
                severity: advisory.severity,
                vulnerableVersions: advisory.vulnerable_versions,
                url: advisory.url,
                shortDescription: advisory.title,
                longDescription: advisory.overview ?? "",
            };

            if (advisory.cvss && advisory.cvss.score > 0 && advisory.cvss.vectorString) {
                vulnerability.cvss = {
                    score: advisory.cvss.score,
                    vectorString: advisory.cvss.vectorString,
                };
            }

            vulnerability.longDescription = this.enhanceLongDescription(vulnerability);

            result.push(vulnerability);
        }

        return result;
    }
}
