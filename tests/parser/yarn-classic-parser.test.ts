import { expect, test } from "bun:test";
import * as path from "node:path";
import { YarnClassicParser } from "../../src/parser";

test("can parse report", async () => {
    const parser = new YarnClassicParser();
    const stream = Bun.file(path.join(import.meta.dir, "../fixtures/report/yarn-classic.jsonl")).stream();

    const result = await parser.parse(stream);

    expect(result).toHaveLength(9);
    expect(result).toMatchSnapshot();
});

test("can parse empty report", async () => {
    const parser = new YarnClassicParser();
    const stream = Bun.file(path.join(import.meta.dir, "../fixtures/report/yarn-classic-empty.jsonl")).stream();

    const result = await parser.parse(stream);

    expect(result).toHaveLength(0);
});

test("skips lines with unknown type", async () => {
    const parser = new YarnClassicParser();

    const jsonl = [
        {
            type: "auditAdvisory",
            data: {
                resolution: {
                    id: 1085693,
                    path: "js-yaml>argparse>underscore.string",
                    dev: false,
                    optional: false,
                    bundled: false,
                },
                advisory: {
                    findings: [{ version: "2.4.0", paths: ["js-yaml>argparse>underscore.string"] }],
                    found_by: null,
                    deleted: null,
                    references:
                        "- https://github.com/epeli/underscore.string/issues/510\n- https://github.com/epeli/underscore.string/pull/517\n- https://github.com/epeli/underscore.string/commit/f486cd684c94c12db48b45d52b1472a1b9661029\n- https://www.npmjs.com/advisories/745\n- https://github.com/advisories/GHSA-v2p6-4mp7-3r9v",
                    created: "2019-06-14T16:26:22.000Z",
                    id: 1085693,
                    npm_advisory_id: null,
                    overview:
                        "Versions of `underscore.string` prior to *3.3.5* are vulnerable to Regular Expression Denial of Service (ReDoS).\n\nThe function `unescapeHTML` is vulnerable to ReDoS due to an overly-broad regex. The slowdown is approximately 2s for 50,000 characters but grows exponentially with larger inputs.\n\n\n## Recommendation\n\nUpgrade to version 3.3.5 or higher.",
                    reported_by: null,
                    title: "Regular Expression Denial of Service in underscore.string",
                    metadata: null,
                    cves: [],
                    access: "public",
                    severity: "moderate",
                    module_name: "underscore.string",
                    vulnerable_versions: "<3.3.5",
                    github_advisory_id: "GHSA-v2p6-4mp7-3r9v",
                    recommendation: "Upgrade to version 3.3.5 or later",
                    patched_versions: ">=3.3.5",
                    updated: "2023-01-09T05:01:40.000Z",
                    cvss: { score: 0, vectorString: null },
                    cwe: ["CWE-400"],
                    url: "https://github.com/advisories/GHSA-v2p6-4mp7-3r9v",
                },
            },
        },
        { type: "foo" },
        {
            type: "auditAdvisory",
            data: {
                resolution: { id: 1085724, path: "js-yaml", dev: false, optional: false, bundled: false },
                advisory: {
                    findings: [{ version: "3.1.0", paths: ["js-yaml"] }],
                    found_by: null,
                    deleted: null,
                    references:
                        "- https://github.com/nodeca/js-yaml/issues/475\n- https://github.com/nodeca/js-yaml/commit/a567ef3c6e61eb319f0bfc2671d91061afb01235\n- https://www.npmjs.com/advisories/788\n- https://www.npmjs.com/advisories/788/versions\n- https://snyk.io/vuln/SNYK-JS-JSYAML-173999\n- https://github.com/advisories/GHSA-2pr6-76vf-7546",
                    created: "2019-06-05T14:35:29.000Z",
                    id: 1085724,
                    npm_advisory_id: null,
                    overview:
                        "Versions of `js-yaml` prior to 3.13.0 are vulnerable to Denial of Service. By parsing a carefully-crafted YAML file, the node process stalls and may exhaust system resources leading to a Denial of Service.\n\n\n## Recommendation\n\nUpgrade to version 3.13.0.",
                    reported_by: null,
                    title: "Denial of Service in js-yaml",
                    metadata: null,
                    cves: [],
                    access: "public",
                    severity: "moderate",
                    module_name: "js-yaml",
                    vulnerable_versions: "<3.13.0",
                    github_advisory_id: "GHSA-2pr6-76vf-7546",
                    recommendation: "Upgrade to version 3.13.0 or later",
                    patched_versions: ">=3.13.0",
                    updated: "2023-01-09T05:01:39.000Z",
                    cvss: { score: 5.9, vectorString: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H" },
                    cwe: ["CWE-400"],
                    url: "https://github.com/advisories/GHSA-2pr6-76vf-7546",
                },
            },
        },
    ];

    const report = await parser.parse(
        new ReadableStream({
            start(controller) {
                for (const line of jsonl) {
                    controller.enqueue(new TextEncoder().encode(JSON.stringify(line) + "\n"));
                }

                controller.close();
            },
        }),
    );

    expect(report).toHaveLength(2);
});

test.each([
    {
        name: "invalid structure",
        jsonl: [{ foo: { bar: true } }],
    },
    {
        name: "missing properties",
        jsonl: [
            {
                type: "auditAdvisory",
                data: {
                    resolution: {
                        id: 1085693,
                        path: "js-yaml>argparse>underscore.string",
                        dev: false,
                        optional: false,
                        bundled: false,
                    },
                    advisory: {
                        findings: [{ version: "2.4.0", paths: ["js-yaml>argparse>underscore.string"] }],
                        found_by: null,
                        deleted: null,
                        references:
                            "- https://github.com/epeli/underscore.string/issues/510\n- https://github.com/epeli/underscore.string/pull/517\n- https://github.com/epeli/underscore.string/commit/f486cd684c94c12db48b45d52b1472a1b9661029\n- https://www.npmjs.com/advisories/745\n- https://github.com/advisories/GHSA-v2p6-4mp7-3r9v",
                        created: "2019-06-14T16:26:22.000Z",
                        id: 1085693,
                        npm_advisory_id: null,
                        overview:
                            "Versions of `underscore.string` prior to *3.3.5* are vulnerable to Regular Expression Denial of Service (ReDoS).\n\nThe function `unescapeHTML` is vulnerable to ReDoS due to an overly-broad regex. The slowdown is approximately 2s for 50,000 characters but grows exponentially with larger inputs.\n\n\n## Recommendation\n\nUpgrade to version 3.3.5 or higher.",
                        reported_by: null,
                        title: "Regular Expression Denial of Service in underscore.string",
                        metadata: null,
                        cves: [],
                        access: "public",
                        severity: "moderate",
                        module_name: "underscore.string",
                        vulnerable_versions: "<3.3.5",
                        github_advisory_id: "GHSA-v2p6-4mp7-3r9v",
                        recommendation: "Upgrade to version 3.3.5 or later",
                        patched_versions: ">=3.3.5",
                        updated: "2023-01-09T05:01:40.000Z",
                        cvss: { score: 0, vectorString: null },
                        cwe: ["CWE-400"],
                        url: "https://github.com/advisories/GHSA-v2p6-4mp7-3r9v",
                    },
                },
            },
            {
                type: "auditAdvisory",
                data: {
                    resolution: { id: 1085724, path: "js-yaml" },
                    advisory: {
                        findings: [{ version: "3.1.0", paths: ["js-yaml"] }],
                        metadata: null,
                        cves: [],
                        access: "public",
                        vulnerable_versions: "<3.13.0",
                        github_advisory_id: "GHSA-2pr6-76vf-7546",
                        recommendation: "Upgrade to version 3.13.0 or later",
                        patched_versions: ">=3.13.0",
                        updated: "2023-01-09T05:01:39.000Z",
                        cvss: { score: 5.9, vectorString: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H" },
                        cwe: ["CWE-400"],
                        url: "https://github.com/advisories/GHSA-2pr6-76vf-7546",
                    },
                },
            },
        ],
    },
])("throws on invalid report with $name", async (args) => {
    const parser = new YarnClassicParser();

    expect(async () => {
        await parser.parse(
            new ReadableStream({
                start(controller) {
                    for (const line of args.jsonl) {
                        controller.enqueue(new TextEncoder().encode(JSON.stringify(line) + "\n"));
                    }

                    controller.close();
                },
            }),
        );
    }).toThrowError("Invalid audit report format");
});

test("throws on invalid report ", async () => {
    const parser = new YarnClassicParser();
    const stream = Bun.file(path.join(import.meta.dir, "../fixtures/report/yarn-classic-garbage.jsonl")).stream();

    expect(async () => {
        await parser.parse(stream);
    }).toThrowError("Invalid audit report data at line 7");
});
