import { describe, expect, test } from "bun:test";
import * as path from "node:path";

import { GithubFormatter } from "../../src/formatter";
import { VulnerabilityFixtures } from "../fixtures/vulnerabilities";

test("no packages", () => {
    const formatter = new GithubFormatter();

    const output = formatter.write([]);

    expect(output).toBeEmpty();
});

describe("single package", () => {
    test("with minimal options", () => {
        const formatter = new GithubFormatter();

        const output = formatter.write([VulnerabilityFixtures.minimal.single()]);

        expect(output).toMatchSnapshot();
    });
    test("with all options", () => {
        const formatter = new GithubFormatter();

        const output = formatter.write([VulnerabilityFixtures.full.single()]);

        expect(output).toMatchSnapshot();
    });
});

describe("multiple packages", () => {
    test("with minimal options", () => {
        const formatter = new GithubFormatter();

        const output = formatter.write(VulnerabilityFixtures.minimal.multiple());

        expect(output).toMatchSnapshot();
    });
    test("with all options", () => {
        const formatter = new GithubFormatter();

        const output = formatter.write(VulnerabilityFixtures.full.multiple());

        expect(output).toMatchSnapshot();
    });
});

describe("output escaping", () => {
    test("correctly escapes title and message", () => {
        const formatter = new GithubFormatter();

        const vulnerability = VulnerabilityFixtures.minimal.single();

        vulnerability.name = "my-\r\npa%ck:a,ge";
        vulnerability.shortDescription = "my-package\r\n vulnera%ble to, some stupid exploit";

        const output = formatter.write([vulnerability]);

        expect(output).toMatchSnapshot();
    });
});

describe("annotate package.json", () => {
    test.each([["package.json"], ["minimal-package.json"]])(
        "includes file path but no position if package was not found in package.json",
        (filename: string) => {
            const packageJsonPath = path.join(import.meta.dir, `../fixtures/${filename}`);

            const formatter = new GithubFormatter({
                packageJsonPath,
            });

            const vulnerability = VulnerabilityFixtures.minimal.single();

            vulnerability.name = "my-unknown-package";

            let output = formatter.write([vulnerability]);

            // Mask file path.
            output = output.replace(/file=([^,:]+)/g, "file=__file__");

            expect(output).toMatchSnapshot();
        },
    );

    test("includes file and position if package was found in package.json", () => {
        const packageJsonPath = path.join(import.meta.dir, "../fixtures/package.json");

        const formatter = new GithubFormatter({
            packageJsonPath,
        });

        let output = formatter.write(VulnerabilityFixtures.minimal.multiple());

        // Mask file path.
        output = output.replace(/file=([^,:]+)/g, "file=__file__");

        expect(output).toMatchSnapshot();
    });

    test("throws when package.json cannot be read", () => {
        const packageJsonPath = path.join(import.meta.dir, "../fixtures/non-existing-package.json");

        const formatter = new GithubFormatter({
            packageJsonPath,
        });

        expect(() => {
            formatter.write([VulnerabilityFixtures.minimal.single()]);
        }).toThrowError(`Could not read '${packageJsonPath}'`);
    });
});
