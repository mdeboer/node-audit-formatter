import { describe, expect, test } from "bun:test";
import * as path from "node:path";
import { PnpmParser } from "../../src/parser";

describe("pnpm", () => {
    test("can parse report", async () => {
        const parser = new PnpmParser();
        const stream = Bun.file(path.join(import.meta.dir, "../fixtures/report/pnpm.json")).stream();

        const result = await parser.parse(stream);

        expect(result).toHaveLength(8);
        expect(result).toMatchSnapshot();
    });

    test("can parse empty report", async () => {
        const parser = new PnpmParser();
        const stream = Bun.file(path.join(import.meta.dir, "../fixtures/report/pnpm-empty.json")).stream();

        const result = await parser.parse(stream);

        expect(result).toHaveLength(0);
    });

    test.each([
        {
            name: "invalid structure",
            json: {
                foo: {
                    bar: true,
                },
            },
        },
        {
            name: "missing properties",
            json: {
                advisories: {
                    1085693: {
                        npm_advisory_id: null,
                        reported_by: null,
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
                        cvss: {
                            score: 0,
                            vectorString: null,
                        },
                        cwe: [
                            "CWE-400",
                        ],
                        url: "https://github.com/advisories/GHSA-v2p6-4mp7-3r9v",
                    },
                },
            },
        },
    ])("throws on invalid report with $name", async (args) => {
        const parser = new PnpmParser();

        expect(async () => {
            await parser.parse(
                new ReadableStream({
                    start(controller) {
                        controller.enqueue(new TextEncoder().encode(JSON.stringify(args.json)));
                        controller.close();
                    },
                }),
            );
        }).toThrowError("Invalid audit report format");
    });
});
