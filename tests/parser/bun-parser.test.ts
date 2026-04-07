import { describe, expect, test } from "bun:test";
import * as path from "node:path";
import { BunParser } from "../../src/parser";

describe("bun", () => {
    test("can parse report", async () => {
        const parser = new BunParser();
        const stream = Bun.file(path.join(import.meta.dir, "../fixtures/report/bun.json")).stream();

        const result = await parser.parse(stream);

        expect(result).toHaveLength(8);
        expect(result).toMatchSnapshot();
    });

    test("can parse empty report", async () => {
        const parser = new BunParser();
        const stream = Bun.file(path.join(import.meta.dir, "../fixtures/report/bun-empty.json")).stream();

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
                "js-yaml": [
                    {
                        id: 1112714,
                        url: "https://github.com/advisories/GHSA-mh29-5h37-fv8m",
                        vulnerable_versions: "<3.14.2",
                        cwe: [
                            "CWE-1321",
                        ],
                        cvss: {
                            score: 5.3,
                            vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                        },
                    },
                ],
            },
        },
    ])("throws on invalid report with $name", async (args) => {
        const parser = new BunParser();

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
