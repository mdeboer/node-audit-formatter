import * as path from "node:path";
import { expect, test } from "bun:test";
import { YarnBerryParser } from "../../src/parser";

test("can parse report", async () => {
    const parser = new YarnBerryParser();
    const stream = Bun.file(path.join(import.meta.dir, "../fixtures/report/yarn-berry.jsonl")).stream();

    const result = await parser.parse(stream);

    expect(result).toHaveLength(8);
    expect(result).toMatchSnapshot();
});

test("can parse empty report", async () => {
    const parser = new YarnBerryParser();
    const stream = Bun.file(path.join(import.meta.dir, "../fixtures/report/yarn-berry-empty.jsonl")).stream();

    const result = await parser.parse(stream);

    expect(result).toHaveLength(0);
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
                value: "js-yaml",
                children: {
                    ID: 1085724,
                    Issue: "Denial of Service in js-yaml",
                    URL: "https://github.com/advisories/GHSA-2pr6-76vf-7546",
                    Severity: "moderate",
                    "Vulnerable Versions": "<3.13.0",
                    "Tree Versions": ["3.1.0"],
                    Dependents: ["test@workspace:."],
                },
            },
            {
                value: "js-yaml",
                children: {
                    ID: 1095058,
                    Issue: "Code Injection in js-yaml",
                    "Tree Versions": ["3.1.0"],
                    Dependents: ["test@workspace:."],
                },
            },
        ],
    },
])("throws on invalid report with $name", async (args) => {
    const parser = new YarnBerryParser();

    expect(async () => {
        await parser.parse(
            new ReadableStream({
                start(controller) {
                    for (const line of args.jsonl) {
                        controller.enqueue(new TextEncoder().encode(JSON.stringify(line)));
                    }

                    controller.close();
                },
            }),
        );
    }).toThrowError("Invalid audit report format");
});

test("throws on invalid report ", async () => {
    const parser = new YarnBerryParser();
    const stream = Bun.file(path.join(import.meta.dir, "../fixtures/report/yarn-berry-garbage.jsonl")).stream();

    expect(async () => {
        await parser.parse(stream);
    }).toThrowError("Invalid audit report data at line 7");
});
