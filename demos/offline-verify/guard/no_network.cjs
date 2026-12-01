'use strict';
/**
 * Offline-verify demo network guard, loaded with `node --require`: connect and lookup
 * entry points throw and log each attempt to the file named by HCPL_NET_LOG.
 */

const fs = require('node:fs');
const dgram = require('node:dgram');
const dns = require('node:dns');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const tls = require('node:tls');

const MARK = 'network access blocked';

function deny(name) {
  return function blocked() {
    const log = process.env.HCPL_NET_LOG;
    if (log) {
      fs.appendFileSync(log, `node ${name}\n`);
    }
    throw new Error(`hornet-cpl offline demo: ${MARK} (${name})`);
  };
}

function block(target, name, label) {
  target[name] = deny(label);
}

block(net, 'connect', 'net.connect');
block(net, 'createConnection', 'net.createConnection');
block(net.Socket.prototype, 'connect', 'net.Socket.connect');
block(dns, 'lookup', 'dns.lookup');
block(dns, 'lookupService', 'dns.lookupService');
block(dns, 'resolve', 'dns.resolve');
block(dns, 'resolve4', 'dns.resolve4');
block(dns, 'resolve6', 'dns.resolve6');
block(dns.promises, 'lookup', 'dns.promises.lookup');
block(dns.promises, 'resolve', 'dns.promises.resolve');
block(http, 'request', 'http.request');
block(http, 'get', 'http.get');
block(https, 'request', 'https.request');
block(https, 'get', 'https.get');
block(tls, 'connect', 'tls.connect');
block(dgram, 'createSocket', 'dgram.createSocket');
block(globalThis, 'fetch', 'fetch');
