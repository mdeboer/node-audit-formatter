import { JsonlParser, ParserError, type Vulnerability } from ".";
import { P, match } from "ts-pattern";

export class YarnBerryParser extends JsonlParser {
    protected override parseLine(line: object): Vulnerability | undefined {
        return match(line)
            .returnType<Vulnerability | undefined>()
            .with(
                {
                    value: P.string.select("name"),
                    children: P.select("advisory", {
                        "ID": P.union(P.string, P.number).optional(),
                        "Issue": P.string,
                        "URL": P.string.optional(),
                        "Severity": P.string,
                        "Vulnerable Versions": P.string,
                    }),
                },
                ({ name, advisory }) => {
                    const vulnerability: Vulnerability = {
                        id: advisory.ID,
                        name,
                        severity: advisory.Severity,
                        vulnerableVersions: advisory["Vulnerable Versions"],
                        url: advisory.URL,
                        shortDescription: advisory.Issue,
                        longDescription: "",
                    };

                    vulnerability.longDescription = this.enhanceLongDescription(vulnerability);

                    return vulnerability;
                },
            )
            .otherwise(() => {
                throw new ParserError("Invalid audit report format.");
            });
    }
}
