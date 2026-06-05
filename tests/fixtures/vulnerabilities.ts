import type { Vulnerability } from "../../src/parser";

const minimal: Vulnerability[] = [
    {
        name: "my-vulnerable-package",
        severity: "moderate",
        vulnerableVersions: ">=1.0.0 <=1.3.2",
        shortDescription: "my-vulnerable-package vulnerable to some stupid exploit",
        longDescription:
            "### Impact\n\nThis package is completely broken\n\n### Workarounds\n\nThere are no known workarounds.",
    },
    {
        name: "my-vulnerable-package",
        severity: "high",
        vulnerableVersions: ">=1.3.0 <=1.3.5",
        shortDescription: "my-vulnerable-package vulnerable to some other stupid exploit",
        longDescription:
            "### Impact\n\nThis package is completely broken and unsafe to use\n\n### Workarounds\n\nThere are no known workarounds, good luck.",
    },
    {
        name: "my-other-vulnerable-package",
        severity: "critical",
        vulnerableVersions: ">=4.0.0 <=4.1.3",
        shortDescription: "my-other-vulnerable-package vulnerable to some stupid exploit",
        longDescription:
            "### Impact\n\nSevere impact, like world ending.\n\n### Workarounds\n\nTurn it off and on again, should do the trick.",
    },
];

const full: Vulnerability[] = [
    {
        name: "my-vulnerable-package",
        path: "my-vulnerable-package",
        url: "https://example.org/advisories/EXAMPLE-1234",
        cvss: {
            score: 5.3,
            vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        },
        severity: "moderate",
        vulnerableVersions: ">=1.0.0 <=1.3.2",
        patchedVersions: ">=1.3.3",
        shortDescription: "my-vulnerable-package vulnerable to some stupid exploit",
        longDescription:
            "### Impact\n\nThis package is completely broken\n\n### Workarounds\n\nThere are no known workarounds.",
    },
    {
        name: "my-vulnerable-package",
        path: "my-other-vulnerable-package>my-vulnerable-package",
        url: "https://example.org/advisories/EXAMPLE-12345",
        cvss: {
            score: 6.8,
            vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        },
        severity: "high",
        vulnerableVersions: ">=1.3.0 <=1.3.5",
        patchedVersions: ">=1.3.6",
        shortDescription: "my-vulnerable-package vulnerable to some other stupid exploit",
        longDescription:
            "### Impact\n\nThis package is completely broken and unsafe to use\n\n### Workarounds\n\nThere are no known workarounds, good luck.",
    },
    {
        name: "my-other-vulnerable-package",
        path: "my-other-vulnerable-package",
        url: "https://example.org/advisories/EXAMPLE-123456",
        cvss: {
            score: 9.3,
            vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        },
        severity: "critical",
        vulnerableVersions: ">=2.0.0 <=3.0.5",
        patchedVersions: ">=4.0.0",
        shortDescription: "my-other-vulnerable-package vulnerable to some random exploit",
        longDescription:
            "### Impact\n\nSevere impact, like world ending.\n\n### Workarounds\n\nTurn it off and on again, should do the trick.",
    },
];

export const VulnerabilityFixtures = {
    minimal: {
        single: (): Vulnerability => Object.assign({}, minimal[0]),
        multiple: (): Vulnerability[] => minimal,
    },
    full: {
        single: (): Vulnerability => Object.assign({}, full[0]),
        multiple: (): Vulnerability[] => full,
    },
};
