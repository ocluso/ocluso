import {
  addArgs,
  commandsProblem,
  expiryProblem,
  nameProblem,
  periodProblem,
  replaceArgs,
  valueProblem,
  type AddInput,
  type ReplaceInput,
} from "./args.ts";
import { findBinary } from "./binary.ts";
import { childEnv } from "./env.ts";
import { parseCheck, parseList, parseProviders, type CheckResult, type List, type Provider } from "./keys.ts";
import { run, type Result } from "./run.ts";
import { clean, sentence } from "./text.ts";

/** An error with a short sentence a person can read. It never has a value in it. */
export class OclusoError extends Error {}

export const INSTALL_HINT = "Ocluso was not found. Install it (brew install ocluso/tap/ocluso) and try again.";

export type ClientOptions = {
  find?: () => Promise<string | undefined>;
  env?: () => Record<string, string>;
  /** Milliseconds. A key check or a new value may wait for the provider or for Touch ID. */
  timeouts?: { read: number; check: number; write: number };
};

export function createClient(opts: ClientOptions = {}) {
  const find = opts.find ?? (() => findBinary());
  const env = opts.env ?? (() => childEnv());
  const timeouts = opts.timeouts ?? { read: 15_000, check: 60_000, write: 90_000 };

  async function call(args: string[], timeoutMs: number, stdin?: string): Promise<{ r: Result; secrets: string[] }> {
    const exe = await find();
    if (!exe) throw new OclusoError(INSTALL_HINT);
    const r = await run(exe, args, { stdin, timeoutMs, env: env() });
    if (r.failedToStart) throw new OclusoError("Ocluso could not be started. Is it still installed?");
    return { r, secrets: stdin ? [stdin.trim()] : [] };
  }

  /** The program's own words, for an error. */
  function failure(r: Result, secrets: string[], what: string): OclusoError {
    if (r.timedOut)
      return new OclusoError(
        `Ocluso did not finish in time (${what}). Look at the list to see whether it went through.`,
      );
    const text = sentence(r.stderr, secrets) || clean(r.stdout, 300, secrets);
    return new OclusoError(text || `Ocluso stopped without saying why (exit code ${r.code}).`);
  }

  return {
    async list(): Promise<List> {
      const { r, secrets } = await call(["list", "--json"], timeouts.read);
      if (r.code !== 0) throw failure(r, secrets, "reading the list");
      let list: List;
      try {
        list = parseList(r.stdout);
      } catch (e) {
        throw new OclusoError((e as Error).message);
      }
      if (list.agentContext) {
        throw new OclusoError(
          "Ocluso thinks an AI agent is running this, so it keeps its answers back. Start Raycast again from the Dock or Spotlight.",
        );
      }
      return list;
    },

    async providers(): Promise<Provider[]> {
      try {
        const { r } = await call(["providers", "--json"], timeouts.read);
        return r.code === 0 ? parseProviders(r.stdout) : [];
      } catch {
        return []; // only for the "open the page" action
      }
    },

    async check(name: string): Promise<CheckResult> {
      const problem = nameProblem(name);
      if (problem) throw new OclusoError(problem);
      const { r, secrets } = await call(["check", name, "--json"], timeouts.check);
      // The exit code says how healthy the key is (1 to 3); the answer is still on stdout.
      if (r.code !== null && r.code >= 0 && r.code <= 3 && r.stdout.trim() !== "") {
        try {
          return parseCheck(r.stdout);
        } catch (e) {
          throw new OclusoError((e as Error).message);
        }
      }
      throw failure(r, secrets, "checking the key");
    },

    /** Adds a key. The value goes in on stdin only. Returns what ocluso said. */
    async add(input: AddInput, value: string): Promise<string> {
      const v = value.trim();
      const problem =
        nameProblem(input.name, v) ??
        valueProblem(v) ??
        commandsProblem(input.commands ?? "") ??
        periodProblem(input.period ?? "");
      if (problem) throw new OclusoError(problem);
      const { r, secrets } = await call(addArgs(input), timeouts.write, v);
      if (r.code !== 0) throw failure(r, secrets, "adding the key");
      return clean(r.stdout.split("\n")[0] ?? "", 200, secrets) || `Stored ${input.name}.`;
    },

    /** Gives a key a new value. The value goes in on stdin only. */
    async replace(input: ReplaceInput, value: string): Promise<string> {
      const v = value.trim();
      const problem = nameProblem(input.name, v) ?? valueProblem(v) ?? expiryProblem(input.expires ?? "");
      if (problem) throw new OclusoError(problem);
      const { r, secrets } = await call(replaceArgs(input), timeouts.write, v);
      if (r.code !== 0) throw failure(r, secrets, "replacing the key");
      return clean(r.stdout.split("\n")[0] ?? "", 200, secrets) || `Replaced ${input.name}.`;
    },
  };
}

export const ocluso = createClient();
