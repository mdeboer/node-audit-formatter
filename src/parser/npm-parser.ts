import { Parser, ParserError, type Vulnerability } from ".";
import { P, match } from "ts-pattern";

export class NpmParser extends Parser {
    public async parse(input: ReadableStream<Uint8Array>): Promise<Vulnerability[]> {
        const json = await input.json();

        const report = match(json)
            .with(
                {
                    auditReportVersion: 2,
                    vulnerabilities: P.record(P.string, {
                        isDirect: P.boolean,
                        via: P.array(
                            P.union(P.string, {
                                source: P.union(P.string, P.number).optional(),
                                name: P.string,
                                title: P.string,
                                url: P.string.optional(),
                                severity: P.string,
                                cvss: P.optional({
                                    score: P.number,
                                    vectorString: P.union(P.string, P.nullish),
                                }),
                                range: P.string,
                            }),
                        ),
                    }).select(),
                },
                (doc) => doc,
            )
            .otherwise(() => {
                throw new ParserError("Invalid audit report format.");
            });

        const result: Vulnerability[] = [];

        for (const item of Object.values(report)) {
            for (const via of item.via) {
                if (typeof via === "string") {
                    continue;
                }

                const vulnerability: Vulnerability = {
                    id: via.source,
                    name: via.name,
                    severity: via.severity,
                    vulnerableVersions: via.range,
                    url: via.url,
                    shortDescription: via.title,
                    longDescription: "",
                };

                if (via.cvss && via.cvss.score > 0 && via.cvss.vectorString) {
                    vulnerability.cvss = {
                        score: via.cvss.score,
                        vectorString: via.cvss.vectorString,
                    };
                }

                vulnerability.longDescription = this.enhanceLongDescription(vulnerability);

                result.push(vulnerability);
            }
        }

        return result;
    }
}
