import { JsonlParser, ParserError, type Vulnerability } from ".";
import { P, match } from "ts-pattern";

export class YarnClassicParser extends JsonlParser {
    protected override parseLine(line: object): Vulnerability | undefined {
        return match(line)
            .returnType<Vulnerability | undefined>()
            .with(
                {
                    type: P.not("auditAdvisory"),
                },
                () => undefined,
            )
            .with(
                {
                    type: "auditAdvisory",
                    data: {
                        advisory: P.select("advisory", {
                            id: P.union(P.string, P.number).optional(),
                            module_name: P.string,
                            severity: P.string,
                            vulnerable_versions: P.string,
                            patched_versions: P.string.optional(),
                            url: P.string.optional(),
                            cvss: P.optional({
                                score: P.number,
                                vectorString: P.union(P.string, P.nullish),
                            }),
                            title: P.string,
                            overview: P.string.optional(),
                        }),
                        resolution: P.select("resolution", {
                            path: P.string.select("path"),
                        }),
                    },
                },
                ({ advisory, resolution }) => {
                    const vulnerability: Vulnerability = {
                        id: advisory.id,
                        name: advisory.module_name,
                        path: resolution.path,
                        severity: advisory.severity,
                        vulnerableVersions: advisory.vulnerable_versions,
                        patchedVersions: advisory.patched_versions,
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

                    return vulnerability;
                },
            )
            .otherwise(() => {
                throw new ParserError("Invalid audit report format.");
            });
    }
}
