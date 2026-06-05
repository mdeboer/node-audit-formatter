import type { Vulnerability } from ".";

export class ParserError extends Error {
}

export abstract class Parser {
    public abstract parse(input: ReadableStream<Uint8Array>): Promise<Vulnerability[]>;

    /**
     * Enhance the long description.
     *
     * This method prepends a human-readable summary to the long description of the {@link Vulnerability}.
     *
     * @param {Vulnerability} vuln
     * @protected
     */
    protected enhanceLongDescription(vuln: Vulnerability): string {
        let longDescription: string
            = `Name: ${vuln.name}\n`
                + `Path: ${vuln.path ?? vuln.name}\n`
                + `Severity: ${vuln.severity}\n`
                + `Vulnerable versions: ${vuln.vulnerableVersions}`;

        if (vuln.patchedVersions) {
            longDescription += `\nPatched versions: ${vuln.patchedVersions}`;
        }

        if (vuln.cvss) {
            longDescription += `\nCVSS: ${vuln.cvss.score} (${vuln.cvss.vectorString})`;
        }

        if (vuln.url) {
            longDescription += `\nURL: ${vuln.url}`;
        }

        longDescription += `\n\n${vuln.shortDescription}`;

        if (vuln.longDescription) {
            longDescription += `\n\n${vuln.longDescription}`;
        }

        return longDescription;
    }
}

export abstract class JsonlParser extends Parser {
    /**
     * Parse stream of JSONL formatted audit report data.
     *
     * @throws {ParserError}
     */
    public async parse(input: ReadableStream<Uint8Array>): Promise<Vulnerability[]> {
        let buffer = new Uint8Array(0);
        let linesRead = 0;
        const vulnerabilities: Vulnerability[] = [];

        for await (const chunk of input) {
            buffer = Buffer.concat([buffer, chunk]);

            const { values, read, error } = Bun.JSONL.parseChunk(buffer);

            linesRead += values.length;

            if (error) {
                throw new ParserError(`Invalid audit report data at line ${linesRead + 1}`, {
                    cause: error,
                });
            }

            for (const value of values) {
                if (!value || typeof value !== "object") {
                    continue;
                }

                const vulnerability = this.parseLine(value);

                if (!vulnerability) {
                    continue;
                }

                vulnerabilities.push(vulnerability);
            }

            buffer = buffer.subarray(read);
        }

        return vulnerabilities;
    }

    protected abstract parseLine(line: object): Vulnerability | undefined;
}
