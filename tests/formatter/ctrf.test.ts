import { beforeEach, describe, expect, setSystemTime, test } from "bun:test";
import { CtrfFormatter } from "../../src/formatter";
import { validateStrict } from "ctrf";

beforeEach(() => {
    // Mock time.
    setSystemTime(new Date("2020-01-01T00:00:00.000Z"));
});

test("no packages", () => {
    const formatter = new CtrfFormatter();

    const output = formatter.write([]);

    expect(output).toMatchSnapshot();
});

describe("single package", () => {
    test("with minimal options", () => {
        const formatter = new CtrfFormatter();

        const output = formatter.write([
            {
                name: "my-package",
                severity: "high",
                vulnerableVersions: ">=1.0.0 <=1.3.2",
                shortDescription: "my-package vulnerable to some stupid exploit",
                longDescription: "",
            },
        ]);

        validateStrict(JSON.parse(output));

        expect(output).toMatchSnapshot();
    });
    test("with all options", () => {
        const formatter = new CtrfFormatter();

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

        validateStrict(JSON.parse(output));

        expect(output).toMatchSnapshot();
    });
});

describe("multiple packages", () => {
    test("with minimal options", () => {
        const formatter = new CtrfFormatter();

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
                shortDescription: "my-other-package vulnerable to yet another stupid exploit",
                longDescription: "",
            },
        ]);

        validateStrict(JSON.parse(output));

        expect(output).toMatchSnapshot();
    });

    test("with all options", () => {
        const formatter = new CtrfFormatter();

        const output = formatter.write([
            {
                name: "my-package",
                path: "my-package",
                url: "https://example.org/advisories/EXAMPLE-1234",
                cvss: {
                    score: 5.3,
                    vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                },
                severity: "moderate",
                vulnerableVersions: ">=1.0.0 <=1.3.2",
                patchedVersions: ">=1.3.3",
                shortDescription: "my-package vulnerable to some stupid exploit",
                longDescription:
                    "### Impact\n\nThis package is completely broken\n\n### Workarounds\n\nThere are no known workarounds.",
            },
            {
                name: "my-package",
                path: "my-other-package>my-package",
                url: "https://example.org/advisories/EXAMPLE-12345",
                cvss: {
                    score: 6.8,
                    vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                },
                severity: "high",
                vulnerableVersions: ">=1.3.0 <=1.3.5",
                patchedVersions: ">=1.3.6",
                shortDescription: "my-package vulnerable to some other stupid exploit",
                longDescription:
                    "### Impact\n\nThis package is completely broken and unsafe to use\n\n### Workarounds\n\nThere are no known workarounds, good luck.",
            },
            {
                name: "my-other-package",
                path: "my-other-package",
                url: "https://example.org/advisories/EXAMPLE-123456",
                cvss: {
                    score: 9.3,
                    vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                },
                severity: "critical",
                vulnerableVersions: ">=2.0.0 <=3.0.5",
                patchedVersions: ">=4.0.0",
                shortDescription: "my-other-package vulnerable to some random exploit",
                longDescription:
                    "### Impact\n\nSevere impact, like world ending.\n\n### Workarounds\n\nTurn it off and on again, should do the trick.",
            },
        ]);

        validateStrict(JSON.parse(output));

        expect(output).toMatchSnapshot();
    });
});
