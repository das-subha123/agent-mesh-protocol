#!/usr/bin/env node
/**
 * `agent-mesh` entry point.
 *
 * Argument parsing uses `node:util` rather than a dependency, so installing the
 * CLI pulls in nothing beyond the ADD packages themselves.
 */

import { parseArgs } from 'node:util';
import { readFileSync } from 'node:fs';

import { generateKeyPair, exportSecretKey, isAddError } from '@agentmesh/core';

import { renderDevBanner, startDevServer } from './commands/dev.js';
import { inspectArtifact, parseArtifact, renderInspect } from './commands/inspect.js';
import { renderInit, renderKeygen, runInit } from './commands/init.js';
import { style } from './output.js';

const USAGE = `
${style.bold('agent-mesh')} — ADD Protocol command line tool

${style.bold('Usage')}
  agent-mesh <command> [options]

${style.bold('Commands')}
  init                 Scaffold an identity and a signed agent.json
  keygen               Generate an identity without writing to disk
  inspect [input]      Decode and verify a token, envelope, or chain
  dev                  Run a local mesh registry, verifier, and ledger

${style.bold('init')}
  --name <text>        Human-readable agent name
  --domain <host>      Domain the agent claims        (default: localhost)
  --url <https url>    Endpoint URL                   (default: https://localhost:8080/a2a)
  --ability <a/b>      Capability offered             (default: example/ping)
  --protocol <p>       a2a | mcp | http               (default: a2a)
  --force              Replace an existing identity   (the old key is unrecoverable)

${style.bold('keygen')}
  --reveal             Print the secret key to stdout

${style.bold('inspect')}
  [input]              An add1. token or JSON. Omit to read stdin.
  --file <path>        Read the artifact from a file
  --json               Emit machine-readable JSON instead of a report

${style.bold('dev')}
  --port <n>           Port to bind                   (default: 4000)
  --host <addr>        Address to bind                (default: 127.0.0.1)

${style.bold('Examples')}
  agent-mesh init --name "Invoice Agent" --domain acme.example
  agent-mesh inspect --file ./.well-known/agent.json
  cat chain.json | agent-mesh inspect
  agent-mesh dev --port 4000
`;

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

async function main(argv: readonly string[]): Promise<number> {
  const command = argv[0];

  if (command === undefined || command === '--help' || command === '-h' || command === 'help') {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }

  if (command === '--version' || command === '-v' || command === 'version') {
    process.stdout.write('agent-mesh 0.1.0 (ADD 0.1)\n');
    return 0;
  }

  const rest = argv.slice(1);

  switch (command) {
    case 'init': {
      const { values } = parseArgs({
        args: [...rest],
        options: {
          name: { type: 'string' },
          domain: { type: 'string' },
          url: { type: 'string' },
          ability: { type: 'string' },
          protocol: { type: 'string' },
          force: { type: 'boolean' },
        },
        allowPositionals: false,
      });

      const options = {
        root: process.cwd(),
        ...(values.name === undefined ? {} : { name: values.name }),
        ...(values.domain === undefined ? {} : { domain: values.domain }),
        ...(values.url === undefined ? {} : { url: values.url }),
        ...(values.ability === undefined ? {} : { ability: values.ability }),
        ...(values.protocol === undefined
          ? {}
          : { protocol: values.protocol as 'a2a' | 'mcp' | 'http' }),
        ...(values.force === undefined ? {} : { force: values.force }),
      };

      const result = await runInit(options);
      process.stdout.write(`${renderInit(result, options)}\n`);
      return 0;
    }

    case 'keygen': {
      const { values } = parseArgs({
        args: [...rest],
        options: { reveal: { type: 'boolean' } },
        allowPositionals: false,
      });

      const keyPair = generateKeyPair();
      process.stdout.write(
        `${renderKeygen(
          { did: keyPair.did, secretKey: exportSecretKey(keyPair) },
          values.reveal === true,
        )}\n`,
      );
      return 0;
    }

    case 'inspect': {
      const { values, positionals } = parseArgs({
        args: [...rest],
        options: { file: { type: 'string' }, json: { type: 'boolean' } },
        allowPositionals: true,
      });

      const input =
        values.file !== undefined
          ? readFileSync(values.file, 'utf8')
          : positionals[0] !== undefined
            ? positionals[0]
            : await readStdin();

      if (input.trim().length === 0) {
        process.stderr.write(`${style.red('nothing to inspect')} — pass a token, --file, or pipe JSON on stdin\n`);
        return 2;
      }

      const result = await inspectArtifact(parseArtifact(input));

      if (values.json === true) {
        process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
      } else {
        process.stdout.write(`${renderInspect(result)}\n`);
      }

      // A failed signature is a non-zero exit, so `inspect` is usable as a gate
      // in a script or CI step rather than only as a human report.
      return result.envelopes.every((envelope) => envelope.signatureValid) ? 0 : 1;
    }

    case 'dev': {
      const { values } = parseArgs({
        args: [...rest],
        options: { port: { type: 'string' }, host: { type: 'string' } },
        allowPositionals: false,
      });

      const server = await startDevServer({
        ...(values.port === undefined ? {} : { port: Number(values.port) }),
        ...(values.host === undefined ? {} : { host: values.host }),
      });

      process.stdout.write(renderDevBanner(server));

      const shutdown = (): void => {
        process.stdout.write(`\n${style.grey('shutting down')}\n`);
        void server.close().then(() => process.exit(0));
      };
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);

      // Resolves only on shutdown.
      await new Promise<void>(() => {});
      return 0;
    }

    default:
      process.stderr.write(`${style.red(`unknown command: ${command}`)}\n${USAGE}\n`);
      return 2;
  }
}

main(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error: unknown) => {
    if (isAddError(error)) {
      process.stderr.write(`${style.red(`[${error.code}]`)} ${error.message.replace(/^\[[^\]]+\]\s*/, '')}\n`);
    } else {
      process.stderr.write(`${style.red('error')} ${error instanceof Error ? error.message : String(error)}\n`);
    }
    process.exitCode = 1;
  });
