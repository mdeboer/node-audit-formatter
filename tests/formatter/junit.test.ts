import { beforeEach, describe, expect, setSystemTime, test } from "bun:test";
import { JUnitFormatter } from "../../src/formatter";

beforeEach(() => {
    // Mock time.
    setSystemTime(new Date("2020-01-01T00:00:00.000Z"));
});

test("no packages", () => {
    const formatter = new JUnitFormatter();

    const output = formatter.write([]);

    expect(output).toMatchSnapshot();
});

describe("single package", () => {
    test("with minimal options", () => {
        const formatter = new JUnitFormatter();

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
    test("with all options", () => {
        const formatter = new JUnitFormatter();

        const output = formatter.write([
            {
                name: "my-package",
                path: "my-other-package>my-package",
                url: "https://example.org/advisories/EXAMPLE-1234",
                cvss: {
                    score: 5.3,
                    vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                },
                severity: "high",
                vulnerableVersions: ">=1.0.0 <=1.3.2",
                patchedVersions: ">=1.3.3",
                shortDescription: "my-package vulnerable to some stupid exploit",
                longDescription:
                    "### Impact\n\nThis package is completely broken\n\n### Workarounds\n\nThere are no known workarounds.",
            },
        ]);

        expect(output).toMatchSnapshot();
    });
});

describe("grouping of packages", () => {
    test("with minimal options", () => {
        const formatter = new JUnitFormatter();

        const output = formatter.write([
            {
                name: "my-package",
                severity: "high",
                vulnerableVersions: ">=1.0.0 <=1.3.2",
                shortDescription: "my-package vulnerable to some stupid exploit",
                longDescription: "",
            },
            {
                name: "my-package",
                severity: "moderate",
                vulnerableVersions: ">=1.3.0 <=1.3.5",
                shortDescription: "my-package vulnerable to some other stupid exploit",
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

    test("with nested path", () => {
        const formatter = new JUnitFormatter();

        const output = formatter.write([
            {
                name: "my-package",
                severity: "high",
                vulnerableVersions: ">=1.0.0 <=1.3.2",
                shortDescription: "my-package vulnerable to some stupid exploit",
                longDescription: "",
            },
            {
                name: "my-package",
                severity: "moderate",
                vulnerableVersions: ">=1.3.0 <=1.3.5",
                shortDescription: "my-package vulnerable to some other stupid exploit",
                longDescription: "",
            },
            {
                name: "my-package",
                path: "my-other-package>my-package",
                severity: "moderate",
                vulnerableVersions: ">=1.3.0 <=1.3.5",
                shortDescription: "my-package required by my-other-package vulnerable to some other stupid exploit",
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
});
