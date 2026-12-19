// Type-check the JSON that Rust actually sends and accepts. The virtual consumer
// imports the same declarations as a wallet, without writing into the checkout.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(new URL('../../../mini-wallet/package.json', import.meta.url));
const ts = require('typescript');

const { records, unions, policies } = JSON.parse(readFileSync(0, 'utf8'));
const callbacks = JSON.parse(readFileSync(new URL('./callbacks.json', import.meta.url)));
const source = [`
import type * as Api from "../src/engine";
type Same<A, B> = [A, B] extends [B, A] ? true : never;
type Optional<T> = { [K in keyof T]-?: {} extends Pick<T, K> ? K : never }[keyof T];
type Nullable<T> = { [K in keyof T]-?: null extends T[K] ? K : never }[keyof T];
type Signal = Api.SignalOk | Api.SignalUnavailable | Api.SignalDenied;
type Factor = Api.KnowledgeFactor | Api.PossessionFactor | Api.InherenceFactor;
type Recipient = Api.RecipientDcApi | Api.RecipientVerifier | Api.RecipientUnverified;
const signal: Same<Api.SignalReading, Signal> = true;
const factor: Same<Api.AuthenticationFactor, Factor> = true;
const recipient: Same<Api.Recipient, Recipient> = true;
`];
const literals = values => values.map(v => JSON.stringify(v)).join(' | ') || 'never';
for (const { name, value, optional, nullable } of records) {
  source.push(`const row${name}: Required<Api.${name}> = ${JSON.stringify(value)};`);
  source.push(`const opt${name}: Same<Optional<Api.${name}>, ${literals(optional)}> = true;`);
  // Serde sometimes accepts null more broadly than the public declaration.
  source.push(`const null${name}: Exclude<Nullable<Api.${name}>, ${literals(nullable)}> extends never ? true : never = true;`);
}
for (const [name, values] of Object.entries(unions)) {
  const unknown = name === 'ClientIdScheme' ? ' | { Unknown: string }' : '';
  source.push(`const variants${name}: Same<Api.${name}, ${literals(values)}${unknown}> = true;`);
}
for (const [name, keys] of Object.entries(callbacks)) {
  source.push(`const keys${name}: Same<keyof Api.${name}, ${literals(keys)}> = true;`);
}
const policy = Object.entries(policies).map(([name, values]) => `${name}?: ${literals(values)}`);
source.push(`const policy: Same<Api.EnginePolicy, { ${policy.join('; ')} }> = true;`);
source.push(`const keys: Same<keyof Api.EnginePolicy, ${literals(Object.keys(policies))}> = true;`);

const path = fileURLToPath(new URL('./consumer.ts', import.meta.url));
const options = { strict: true, exactOptionalPropertyTypes: true, noEmit: true, types: [] };
const host = ts.createCompilerHost(options);
host.readFile = file => file === path ? source.join('\n') : ts.sys.readFile(file);
const program = ts.createProgram([path], options, host);
const errors = ts.getPreEmitDiagnostics(program);
if (errors.length) {
  console.error(ts.formatDiagnosticsWithColorAndContext(errors, host));
  process.exitCode = 1;
}
