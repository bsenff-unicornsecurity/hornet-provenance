#!/usr/bin/env node
/**
 * hornet-cpl: the command-line interface of the HORNET CPL TypeScript SDK.
 *
 * A thin wrapper around dist/cli.js (run `npm run build` first). The exit
 * status is set with process.exitCode so that buffered output is flushed.
 */

'use strict';

const { main } = require('../dist/cli.js');

process.exitCode = main(process.argv.slice(2));
