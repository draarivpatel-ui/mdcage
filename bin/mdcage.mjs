#!/usr/bin/env node
import fs from 'node:fs/promises';
import process from 'node:process';
import { auditMarkdown, createMarkdownPolicy, extractLinks, sanitizeMarkdown, MDCAGE_VERSION } from '../src/index.mjs';
import { sanitizeConsoleText } from '../src/text-utils.mjs';

function usage() {
  return [
    'mdcage ' + MDCAGE_VERSION,
    '',
    'Usage:',
    '  mdcage audit <file|-> [--json] [--preset strict|agent|docs] [--max-bytes n]',
    '  mdcage sanitize <file|-> [--out file] [--json] [--preset strict|agent|docs] [--max-bytes n]',
    '  mdcage extract-links <file|-> [--json] [--preset strict|agent|docs] [--max-bytes n]',
    '',
    'Exit codes: 0 safe, 1 unsafe, 2 usage or input error.'
  ].join('\n');
}

function errorOut(message) {
  process.stderr.write('mdcage: ' + sanitizeConsoleText(String(message)) + '\n');
}

function parseInteger(value, flag) {
  if (!/^[0-9]+$/.test(value)) throw new Error(flag + ' must be a positive integer');
  const number = Number(value);
  if (!Number.isSafeInteger(number) || number < 1 || number > 4294967295) throw new Error(flag + ' is outside the supported range');
  return number;
}

function parseArgs(argv) {
  if (argv.length === 0) throw new Error('missing command');
  if (argv.includes('--help') || argv.includes('-h')) return { help: true };
  if (argv.includes('--version')) return { version: true };
  const command = argv[0];
  if (!['audit', 'sanitize', 'extract-links'].includes(command)) throw new Error('unknown command: ' + command);
  const options = { json: false };
  const positional = [];
  for (let index = 1; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--json') options.json = true;
    else if (arg === '--preset') {
      index += 1;
      if (index >= argv.length) throw new Error('--preset requires a value');
      options.preset = argv[index];
    } else if (arg === '--out') {
      index += 1;
      if (index >= argv.length) throw new Error('--out requires a value');
      options.out = argv[index];
    } else if (arg === '--max-bytes') {
      index += 1;
      if (index >= argv.length) throw new Error('--max-bytes requires a value');
      options.maxBytes = parseInteger(argv[index], '--max-bytes');
    } else if (arg.startsWith('--')) {
      throw new Error('unknown option: ' + arg);
    } else {
      positional.push(arg);
    }
  }
  if (positional.length !== 1) throw new Error('exactly one input file or - is required');
  if (options.out !== undefined && command !== 'sanitize') throw new Error('--out is only valid with sanitize');
  return { command, file: positional[0], options };
}

async function readStdinBuffer(byteLimit) {
  const chunks = [];
  let retained = 0;
  for await (const chunk of process.stdin) {
    const buffer = Buffer.from(chunk);
    const remaining = Math.max(0, byteLimit - retained);
    if (remaining > 0) {
      const allowed = Math.min(buffer.length, remaining);
      chunks.push(buffer.subarray(0, allowed));
      retained += allowed;
    }
    if (buffer.length > remaining) {
      process.stdin.destroy();
      break;
    }
  }
  return Buffer.concat(chunks);
}

function decodeUtf8(buffer) {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(buffer);
  } catch {
    const error = new Error('input is not valid UTF-8');
    error.code = 'MDCAGE_INVALID_UTF8';
    throw error;
  }
}

function policyOptions(cliOptions) {
  const output = {};
  if (cliOptions.preset !== undefined) output.preset = cliOptions.preset;
  if (cliOptions.maxBytes !== undefined) output.maxBytes = cliOptions.maxBytes;
  return output;
}

function printFindings(findings) {
  for (const finding of findings.slice(0, 20)) {
    process.stdout.write('  line ' + finding.line + ', column ' + finding.column + ': ' + finding.code + ' - ' + finding.message + '\n');
  }
  if (findings.length > 20) process.stdout.write('  ... ' + (findings.length - 20) + ' more finding(s)\n');
}

async function main() {
  let parsed;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (error) {
    errorOut(error.message);
    process.stderr.write(usage() + '\n');
    return 2;
  }
  if (parsed.help) {
    process.stdout.write(usage() + '\n');
    return 0;
  }
  if (parsed.version) {
    process.stdout.write(MDCAGE_VERSION + '\n');
    return 0;
  }
  const options = policyOptions(parsed.options);
  let inputByteLimit;
  try {
    inputByteLimit = createMarkdownPolicy(options).maxBytes + 4;
  } catch (error) {
    errorOut(error && error.message ? error.message : error);
    return 2;
  }
  let input;
  try {
    const buffer = parsed.file === '-' ? await readStdinBuffer(inputByteLimit) : await fs.readFile(parsed.file);
    input = decodeUtf8(buffer);
  } catch (error) {
    errorOut(error.code === 'MDCAGE_INVALID_UTF8' ? 'input is not valid UTF-8' : 'cannot read input: ' + error.message);
    return 2;
  }
  try {
    if (parsed.command === 'audit') {
      const report = auditMarkdown(input, options);
      if (parsed.options.json) {
        process.stdout.write(JSON.stringify(report, null, 2) + '\n');
      } else {
        process.stdout.write((report.safe ? 'safe' : 'unsafe') + '\n');
        process.stdout.write('findings: ' + report.findings.length + '\n');
        process.stdout.write('links: ' + report.links.length + '\n');
        printFindings(report.findings);
      }
      return report.safe ? 0 : 1;
    }
    if (parsed.command === 'sanitize') {
      const result = sanitizeMarkdown(input, options);
      if (parsed.options.out !== undefined) {
        await fs.writeFile(parsed.options.out, result.markdown, 'utf8');
      } else {
        process.stdout.write(result.markdown);
        if (result.markdown.length > 0 && !result.markdown.endsWith('\n')) process.stdout.write('\n');
      }
      if (parsed.options.json) {
        process.stderr.write(JSON.stringify({ changed: result.changed, findings: result.findings, stats: result.stats }, null, 2) + '\n');
      }
      return result.findings.length === 0 ? 0 : 1;
    }
    const links = extractLinks(input, options);
    const report = auditMarkdown(input, options);
    if (parsed.options.json) {
      process.stdout.write(JSON.stringify(links, null, 2) + '\n');
    } else {
      for (const link of links) {
        process.stdout.write(link.type + '\t' + (link.scheme || 'relative') + '\t' + link.risk + '\t' + JSON.stringify(link.destination) + '\n');
      }
    }
    return report.safe ? 0 : 1;
  } catch (error) {
    errorOut(error && error.message ? error.message : error);
    return 2;
  }
}

main().then((code) => {
  process.exitCode = code;
}).catch((error) => {
  errorOut(error && error.message ? error.message : error);
  process.exitCode = 2;
});
