import { beforeEach, describe, expect, setSystemTime, test } from "bun:test";
import { validateStrict } from "ctrf";

import { CtrfFormatter } from "../../src/formatter";
import { VulnerabilityFixtures } from "../fixtures/vulnerabilities";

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

        const output = formatter.write([VulnerabilityFixtures.minimal.single()]);

        validateStrict(JSON.parse(output));

        expect(output).toMatchSnapshot();
    });
    test("with all options", () => {
        const formatter = new CtrfFormatter();

        const output = formatter.write([VulnerabilityFixtures.full.single()]);

        validateStrict(JSON.parse(output));

        expect(output).toMatchSnapshot();
    });
});

describe("multiple packages", () => {
    test("with minimal options", () => {
        const formatter = new CtrfFormatter();

        const output = formatter.write(VulnerabilityFixtures.minimal.multiple());

        validateStrict(JSON.parse(output));

        expect(output).toMatchSnapshot();
    });

    test("with all options", () => {
        const formatter = new CtrfFormatter();

        const output = formatter.write(VulnerabilityFixtures.full.multiple());

        validateStrict(JSON.parse(output));

        expect(output).toMatchSnapshot();
    });
});
