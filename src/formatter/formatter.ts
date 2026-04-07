import type { Vulnerability } from "../parser";

export interface Formatter {
    write(vulnerabilities: Vulnerability[]): string;
}
