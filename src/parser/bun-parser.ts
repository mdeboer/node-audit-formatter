import { Parser, ParserError, type Vulnerability } from ".";
import { P, match } from "ts-pattern";

export class BunParser extends Parser {
    public async parse(input: ReadableStream<Uint8Array>): Promise<Vulnerability[]> {
        const json = await input.json();

        const report = match(json)
            .with(
                P.record(
                    P.string,
                    P.array({
                        id: P.union(P.string, P.number).optional(),
                        url: P.string.optional(),
                        title: P.string,
                        severity: P.string,
                        vulnerable_versions: P.string,
                        cvss: P.optional({
                            score: P.number,
                            vectorString: P.union(P.string, P.nullish),
                        }),
                    }),
                ),
                (packages) => packages,
            )
            .otherwise(() => {
                throw new ParserError("Invalid audit report format.");
            });

        const result: Vulnerability[] = [];

        for (const [name, advisories] of Object.entries(report)) {
            for (const advisory of advisories) {
                const vulnerability: Vulnerability = {
                    id: advisory.id,
                    name: name,
                    severity: advisory.severity,
                    vulnerableVersions: advisory.vulnerable_versions,
                    url: advisory.url,
                    shortDescription: advisory.title,
                    longDescription: "",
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
        }

        return result;
    }
}
