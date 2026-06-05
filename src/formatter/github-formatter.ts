import type { Formatter } from "./formatter";
import type { Vulnerability } from "../parser";
import type { StringNode, MemberNode, ObjectNode } from "@humanwhocodes/momoa";
import * as fs from "node:fs";
import * as os from "node:os";
import { parse as parseAst, iterator as astIterator } from "@humanwhocodes/momoa";

export interface GithubFormatterOptions {
    /**
     * Path to audited package.json.
     */
    packageJsonPath?: string;
}

/**
 * GitHub formatter.
 *
 * Outputs error message workflow commands to create annotations.
 *
 * @see https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#setting-an-error-message
 */
export class GithubFormatter implements Formatter {
    constructor(private options: GithubFormatterOptions = {}) {
    }

    public write(vulnerabilities: Vulnerability[]): string {
        const lines: string[] = [];
        let dependencies: MemberNode[] = [];

        if (typeof this.options.packageJsonPath !== "undefined") {
            dependencies = this.parsePackageJson(this.options.packageJsonPath);
        }

        for (const vulnerability of vulnerabilities) {
            const { line, col, endColumn } = this.findPositionInPackageJson(vulnerability, dependencies);

            lines.push(
                this.createError(vulnerability.shortDescription, {
                    title: `${vulnerability.name} ${vulnerability.vulnerableVersions} (${vulnerability.severity})`,
                    file: this.options.packageJsonPath,
                    line,
                    col,
                    endColumn,
                }),
            );
        }

        if (lines.length === 0) {
            return "";
        }

        return lines.join(os.EOL) + os.EOL;
    }

    private createError(message: string, params: Record<string, string | number | undefined>): string {
        const outputParams: string[] = [];

        for (const [k, v] of Object.entries(params)) {
            if (typeof v === "undefined" || v === null || v === "") {
                continue;
            }

            outputParams.push(`${k}=${this.escapeProperty(v.toString())}`);
        }

        if (outputParams.length === 0) {
            return `::error::${this.escapeData(message)}`;
        }

        return `::error ${outputParams.join(",")}::${this.escapeData(message)}`;
    }

    /**
     * Parse package.json and find (dev) dependencies as nodes in AST.
     *
     * Parses package.json from {@link path} into an AST and returns all dependencies and devDependencies member nodes.
     * These nodes not only contain the package name and version but also the line and column they can be found in the
     * package.json file.
     *
     * @param path Path to package.json
     *
     * @return All (dev) dependencies as AST nodes.
     */
    private parsePackageJson(path: string): MemberNode[] {
        if (!fs.existsSync(path)) {
            throw Error(`Could not read '${path}'`);
        }

        const ast = parseAst(fs.readFileSync(path).toString("utf-8"));
        const dependencies: MemberNode[] = [];

        let foundDependencies = false;
        let foundDevDependencies = false;

        for (const { node, phase } of astIterator(ast)) {
            if (phase !== "enter" || node.type !== "Member") {
                continue;
            }

            const nodeName = ((node as MemberNode)?.name as StringNode)?.value;

            if (nodeName === "dependencies" && (node as MemberNode).value.type === "Object") {
                dependencies.push(...((node as MemberNode).value as ObjectNode).members);
                foundDependencies = true;
            }
            else if (nodeName === "devDependencies" && (node as MemberNode).value.type === "Object") {
                dependencies.push(...((node as MemberNode).value as ObjectNode).members);
                foundDevDependencies = true;
            }

            if (foundDependencies && foundDevDependencies) {
                break;
            }
        }

        return dependencies;
    }

    private findPositionInPackageJson(vulnerability: Vulnerability, dependencies: MemberNode[]) {
        for (const node of dependencies) {
            if (node.name.type !== "String" || node.value.type !== "String") {
                continue;
            }

            const name = (node.name as StringNode).value;

            if (vulnerability.name === name) {
                return {
                    col: node.loc.start.column,
                    endColumn: node.loc.end.column,
                    line: node.loc.start.line,
                };
            }
        }

        return {};
    }

    /**
     * Escape data (message).
     *
     * Taken from package @actions/core.
     *
     * @see https://github.com/actions/toolkit/tree/main/packages/core
     */
    private escapeData(s: string): string {
        return s
            .replace(/%/g, "%25")
            .replace(/\r/g, "%0D")
            .replace(/\n/g, "%0A");
    }

    /**
     * Escape property value.
     *
     * Taken from package @actions/core.
     *
     * @see https://github.com/actions/toolkit/tree/main/packages/core
     */
    private escapeProperty(s: string): string {
        return s
            .replace(/%/g, "%25")
            .replace(/\r/g, "%0D")
            .replace(/\n/g, "%0A")
            .replace(/:/g, "%3A")
            .replace(/,/g, "%2C");
    }
}
