#!/usr/bin/env node
// Record what the TypeScript SDK signs for an `exact` payment into
// tests/fixtures/exact-payment.json, which tests/test_recipient_checksum.py
// compares against this package. Never edited by hand.
//
//   node scripts/exact_payment_vectors.mjs --ts-root ../uvd-x402-sdk-typescript           # write
//   node scripts/exact_payment_vectors.mjs --ts-root ../uvd-x402-sdk-typescript --check   # exit 1 on drift
//
// Offline. --ts-root is a checkout of the TypeScript SDK with its dependencies
// installed and built (`npm ci && npm run build`): the headers come out of its
// dist/, through X402Client.createPayment, not out of code written here.
//
// Pinned for both SDKs: the payer's key (the byte 0x11 repeated 32 times, a
// public test key; it is built at runtime and never written to the fixture),
// the EIP-3009 nonce (the byte 0x22 repeated 32 times), the clock and the
// window, which is passed explicitly because the default of each SDK differs.
//
// What goes into the fixture:
// - payments: per EVM network of the TypeScript SDK, the v1 and v2 headers of
//   the same USDC payment, its recipient given in lowercase.
// - spellings: per spelling of a recipient, what X402Client.createPayment and
//   EnvKeyAdapter.signEIP3009 (ethers.getAddress alone) do with it.

import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURE = join(REPO_ROOT, 'tests', 'fixtures', 'exact-payment.json');
const NOW = 1_800_000_000;
const VALID_SECONDS = 3600;
const AMOUNT = '0.01';
// One of the examples of EIP-55: letters in both cases.
const RECIPIENT = '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359';

function parseArgs(argv) {
  const args = { tsRoot: undefined, check: false };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--check') args.check = true;
    else if (argv[i] === '--ts-root') args.tsRoot = argv[++i];
    else throw new Error(`unknown argument: ${argv[i]}`);
  }
  if (!args.tsRoot) throw new Error('--ts-root <checkout of the TypeScript SDK> is required');
  return args;
}

function spellingsOf(ethers) {
  const digits = RECIPIENT.slice(2);
  const wrong = (from, to) => RECIPIENT.replace(from, to);
  return {
    checksum: RECIPIENT,
    lowercase: RECIPIENT.toLowerCase(),
    uppercase: `0x${digits.toUpperCase()}`,
    'one letter in the wrong case': wrong('fB', 'fb'),
    'last letter in the wrong case': wrong('c5d359', 'c5D359'),
    'one digit mistyped': wrong('5d359', '5d358'),
    'every letter in the wrong case': `0x${[...digits]
      .map((c) => (c === c.toUpperCase() ? c.toLowerCase() : c.toUpperCase()))
      .join('')}`,
    'digits only': `0x${'1234567890'.repeat(4)}`,
    'zero address': `0x${'0'.repeat(40)}`,
    '0X prefix': `0X${digits.toUpperCase()}`,
    'no prefix': digits,
    'no prefix, lowercase': digits.toLowerCase(),
    'no prefix, wrong checksum': wrong('fB', 'fb').slice(2),
    'trailing newline': `${RECIPIENT}\n`,
    'surrounding spaces': ` ${RECIPIENT} `,
    '39 digits': RECIPIENT.slice(0, -1),
    '41 digits': `${RECIPIENT}0`,
    'fullwidth digit': `0x\uff11${digits.slice(1).toLowerCase()}`,
    empty: '',
    icap: ethers.getIcapAddress(RECIPIENT),
  };
}

async function record(tsRoot) {
  const require = createRequire(join(resolve(tsRoot), 'package.json'));
  const { version } = require('./package.json');
  const sdk = require('./dist/index.js');
  const { ethers } = require('ethers');

  ethers.randomBytes.register((length) => new Uint8Array(length).fill(0x22));
  Date.now = () => NOW * 1000;
  const key = `0x${'11'.repeat(32)}`;

  const pay = async (network, recipient, x402Version) => {
    const client = new sdk.X402Client({ defaultChain: network });
    await client.connectWithPrivateKey(key, network);
    const { paymentHeader } = await client.createPayment({
      recipient,
      amount: AMOUNT,
      network,
      x402Version,
      validitySeconds: VALID_SECONDS,
    });
    return paymentHeader;
  };
  const recipientOf = (header) =>
    JSON.parse(Buffer.from(header, 'base64').toString('utf8')).payload.authorization.to;
  const verdict = async (sign) => {
    try {
      return { verdict: 'sign', to: await sign() };
    } catch {
      return { verdict: 'refuse' };
    }
  };

  const payments = [];
  for (const chain of sdk.getChainsByNetworkType('evm').filter((c) => c.x402.enabled)) {
    payments.push({
      network: chain.name,
      chain_id: chain.chainId,
      v1: await pay(chain.name, RECIPIENT.toLowerCase(), 1),
      v2: await pay(chain.name, RECIPIENT.toLowerCase(), 2),
    });
  }

  const spellings = [];
  const wallet = new sdk.EnvKeyAdapter(key);
  for (const [id, input] of Object.entries(spellingsOf(ethers))) {
    spellings.push({
      id,
      input,
      client: await verdict(async () => recipientOf(await pay('base', input, 1))),
      sign_eip3009: await verdict(
        async () =>
          (await wallet.signEIP3009({ to: input, amountUsdc: Number(AMOUNT), network: 'base' })).to,
      ),
    });
  }

  return {
    _note:
      'Written by scripts/exact_payment_vectors.mjs from the TypeScript SDK; never edited by hand. ' +
      'The payer key is the byte 0x11 repeated 32 times and the nonce the byte 0x22 repeated 32 times.',
    ts_version: version,
    now: NOW,
    valid_seconds: VALID_SECONDS,
    amount: AMOUNT,
    recipient: RECIPIENT,
    payments,
    spellings,
  };
}

const args = parseArgs(process.argv.slice(2));
const recorded = `${JSON.stringify(await record(args.tsRoot), null, 2)}\n`;
if (args.check) {
  const committed = readFileSync(FIXTURE, 'utf8').replaceAll('\r\n', '\n');
  // The release is a pointer: another one that signs the same is not a drift.
  const body = (text) => JSON.stringify({ ...JSON.parse(text), ts_version: undefined });
  if (body(committed) !== body(recorded)) {
    console.error('tests/fixtures/exact-payment.json is not what this TypeScript SDK signs');
    process.exit(1);
  }
  console.log(`OK: uvd-x402-sdk ${JSON.parse(recorded).ts_version} signs the committed vectors`);
} else {
  writeFileSync(FIXTURE, recorded);
  console.log(`wrote ${FIXTURE}`);
}
// The clients keep an RPC provider open; nothing was asked to it.
process.exit(0);
