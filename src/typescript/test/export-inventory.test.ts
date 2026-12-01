import {
  CPLEmitter,
  EXPORT_INVENTORY,
  MemoryRecordStore,
  Signer,
  buildExportInventory,
  collect,
  generateKeypair,
  keyIdFor,
  pel,
  verifyExportInventory,
  type InventoryEntry,
} from '../src/core';

it('checks the signed export inventory apart from CPL ancestry validation', () => {
  const { privateKey, publicKey } = generateKeypair();
  const signer = new Signer(privateKey, 'publisher');
  const keys = pel.canonicalize([
    { algorithm: 'ed25519', key_id: keyIdFor(publicKey), public_key: publicKey },
  ]);
  const emitter = new CPLEmitter();
  const base = { producerType: 'tool', producerId: 'test-service', signer } as const;
  const included = emitter.emit({ ...base, operation: 'retrieve', content: 'included' });
  const missing = emitter.emit({ ...base, operation: 'retrieve', content: 'missing' });
  const store = new MemoryRecordStore();
  store.put(included);
  const artifact = Buffer.from('report');
  function verify(inventory: InventoryEntry[]) {
    const terminal = emitter.emit({
      ...base,
      operation: 'compose',
      content: artifact,
      parentRecords: [included],
      extensions: { [EXPORT_INVENTORY]: inventory },
    });
    return verifyExportInventory(pel.canonicalize(collect(terminal, store, 'case.json')), keys, {
      artifact,
    });
  }
  expect(verify(buildExportInventory([included])).valid).toBe(true);
  const result = verify(buildExportInventory([included, missing]));
  expect(result.chain.valid).toBe(true);
  expect(result.valid).toBe(false);
  expect(result.inventory?.missing).toEqual([missing.record_id]);
  expect(verify([]).inventory?.extra).toEqual([included.record_id]);
  expect(
    verify([{ record_id: included.record_id, record_hash: missing.integrity.record_hash }])
      .inventory?.hashMismatch,
  ).toEqual([included.record_id]);
  expect(
    verify([...buildExportInventory([included]), ...buildExportInventory([included])]).inventory
      ?.errorCode,
  ).toBe('invalid_inventory');
});

it('does not accept an unsigned export inventory through forwarded chain options', () => {
  const terminal = new CPLEmitter().emit({
    producerType: 'tool',
    producerId: 'test-service',
    operation: 'compose',
    content: 'report',
    extensions: { [EXPORT_INVENTORY]: [], 'x-hcpl-profile': { signing: 'chained-only' } },
  });
  const bundle = pel.canonicalize(collect(terminal, new MemoryRecordStore(), 'case.json'));
  const options = { artifact: Buffer.from('report'), acceptProfiles: ['chained-only'] };
  expect(verifyExportInventory(bundle, '[]', options).valid).toBe(false);
});
