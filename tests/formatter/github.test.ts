import { expect, test } from "bun:test";
import * as path from "node:path";
import { GithubFormatter } from "../../src/formatter/github-formatter.ts";

test("single package", () => {
    const formatter = new GithubFormatter();

    const output = formatter.write([
        {
            name: "my-package",
            severity: "high",
            vulnerableVersions: ">=1.0.0 <=1.3.2",
            shortDescription: "my-package vulnerable to some stupid exploit",
            longDescription: "",
        },
    ]);

    expect(output).toMatchSnapshot();
});

test("multiple packages", () => {
    const formatter = new GithubFormatter();

    const output = formatter.write([
        {
            name: "my-package",
            severity: "high",
            vulnerableVersions: ">=1.0.0 <=1.3.2",
            shortDescription: "my-package vulnerable to some stupid exploit",
            longDescription: "",
        },
        {
            name: "my-other-package",
            severity: "moderate",
            vulnerableVersions: ">=4.0.0 <=4.1.3",
            shortDescription: "my-other-package vulnerable to some stupid exploit",
            longDescription: "",
        },
    ]);

    expect(output).toMatchSnapshot();
});

test("correctly escapes title and message", () => {
    const formatter = new GithubFormatter();

    const output = formatter.write([
        {
            name: "my-\r\npa%ck:a,ge",
            severity: "high",
            vulnerableVersions: ">=1.0.0 <=1.3.2",
            shortDescription: "my-package\r\n vulnera%ble to, some stupid exploit",
            longDescription: "",
        },
    ]);

    expect(output).toMatchSnapshot();
});

test.each([
    ["package.json"],
    ["minimal-package.json"],
])("includes file path but no position if package was not found in package.json", (filename: string) => {
    const packageJsonPath = path.join(import.meta.dir, `../fixtures/${filename}`);

    const formatter = new GithubFormatter({
        packageJsonPath,
    });

    let output = formatter.write([
        {
            name: "my-package",
            severity: "high",
            vulnerableVersions: ">=1.0.0 <=1.3.2",
            shortDescription: "my-package vulnerable to some stupid exploit",
            longDescription: "",
        },
    ]);

    // Mask file path.
    output = output.replace(/file=([^,:]+)/g, "file=__file__");

    expect(output).toMatchSnapshot();
});

test("includes file and position if package was found in package.json", () => {
    const packageJsonPath = path.join(import.meta.dir, "../fixtures/package.json");

    const formatter = new GithubFormatter({
        packageJsonPath,
    });

    let output = formatter.write([
        {
            name: "my-vulnerable-package",
            severity: "high",
            vulnerableVersions: ">=1.0.0 <=1.3.2",
            shortDescription: "my-package vulnerable to some stupid exploit",
            longDescription: "",
        },
        {
            name: "my-vulnerable-dev-package",
            severity: "moderate",
            vulnerableVersions: ">=4.0.0 <=4.1.3",
            shortDescription: "my-other-package vulnerable to some stupid exploit",
            longDescription: "",
        },
    ]);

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
        formatter.write([
            {
                name: "my-package",
                severity: "high",
                vulnerableVersions: ">=1.0.0 <=1.3.2",
                shortDescription: "my-package vulnerable to some stupid exploit",
                longDescription: "",
            },
        ]);
    }).toThrowError(`Could not read '${packageJsonPath}'`);
});
