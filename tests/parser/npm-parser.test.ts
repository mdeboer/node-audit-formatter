import { describe, expect, test } from "bun:test";
import * as path from "node:path";
import { NpmParser } from "../../src/parser";

describe("npm", () => {
    test("can parse report", async () => {
        const parser = new NpmParser();
        const stream = Bun.file(path.join(import.meta.dir, "../fixtures/report/npm.json")).stream();

        const result = await parser.parse(stream);

        expect(result).toHaveLength(8);
        expect(result).toMatchSnapshot();
    });

    test("can parse empty report", async () => {
        const parser = new NpmParser();
        const stream = Bun.file(path.join(import.meta.dir, "../fixtures/report/npm-empty.json")).stream();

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
                vulnerabilities: {
                    argparse: {
                        name: "argparse",
                        isDirect: false,
                        via: ["underscore", "underscore.string"],
                        range: "<=0.1.16",
                    },
                },
            },
        },
        {
            name: "invalid audit report version",
            json: {
                auditReportVersion: 1,
                vulnerabilities: {
                    argparse: {
                        name: "argparse",
                        severity: "critical",
                        isDirect: false,
                        via: ["underscore", "underscore.string"],
                        effects: ["js-yaml"],
                        range: "<=0.1.16",
                        nodes: ["node_modules/argparse"],
                        fixAvailable: {
                            name: "xmlbuilder2",
                            version: "4.0.3",
                            isSemVerMajor: true,
                        },
                    },
                },
            },
        },
    ])("throws on invalid report with $name", async (args) => {
        const parser = new NpmParser();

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
