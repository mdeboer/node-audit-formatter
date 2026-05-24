#!/usr/bin/env bun

import { Argument, Command, Option } from "@commander-js/extra-typings";
import { BunParser, NpmParser, type Parser, PnpmParser, YarnBerryParser, YarnClassicParser } from "./parser";
import { CtrfFormatter, type Formatter, JUnitFormatter } from "./formatter";
import { match } from "ts-pattern";
import { GithubFormatter } from "./formatter/github-formatter.ts";

const app = new Command()
    .showHelpAfterError(true)
    .showSuggestionAfterError(true)
    .name(process.env.npm_package_name ?? "")
    .version(process.env.npm_package_version ?? "")
    .addArgument(
        (new Argument(
            "<package-manager>",
            "Package manager used to generate input audit report.",
        ))
            .choices([
                "bun",
                "npm",
                "pnpm",
                "yarn",
                "yarn-berry",
                "yarn-classic",
            ]),
    )
    .addOption(
        (new Option("-f, --format <format>", "Output report format."))
            .choices([
                "junit",
                "ctrf",
            ])
            .default("junit"),
    )
    .addOption(
        (new Option("-i, --input <path>", "Path to input file."))
            .default("-", "\"-\", read from stdin"),
    )
    .addOption(
        (new Option("-o, --output <path>", "Path to output file."))
            .default("-", "\"-\", output to stdout"),
    )
    .addOption(
        new Option("-p, --package-json", "Path to audited package.json."),
    );

app.action(async (packageManager, options) => {
    const parser = match(packageManager.toLowerCase())
        .returnType<Parser>()
        .with("bun", () => new BunParser())
        .with("npm", () => new NpmParser())
        .with("pnpm", () => new PnpmParser())
        .with("yarn", "yarn-berry", () => new YarnBerryParser())
        .with("yarn-classic", () => new YarnClassicParser())
        .otherwise(() => app.error(`Unsupported package manager '${packageManager}'.`));

    const formatter = match((options.format ?? "junit").toLowerCase())
        .returnType<Formatter>()
        .with("junit", () => new JUnitFormatter())
        .with("crtf", () => new CtrfFormatter())
        .with("github", () => new GithubFormatter())
        .otherwise(() => app.error(`Unsupported output format '${options.format}'.`));

    // Write report.
    const inputStream = options.input === "-" ? Bun.stdin.stream() : Bun.file(options.input).stream();

    const output = formatter!.write(await parser!.parse(inputStream));

    if (options.output === "-") {
        await Bun.stdout.write(output);
        return;
    }

    await Bun.write(Bun.file(options.output), output, { createPath: true });
});

app.parse(Bun.argv);
