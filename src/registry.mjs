// Deploy + use the Sentinel attestation registry on Stellar testnet.
// Throwaway friendbot account, no real funds, no user wallet.
//   node src/registry.mjs deploy <registry.wasm>
//   node src/registry.mjs attest <contractId> <reportHashHex> <score> <grade> <subject>
//   node src/registry.mjs verify <contractId> <reportHashHex> <score>
//   node src/registry.mjs recent <contractId> [limit]
import { readFileSync } from "node:fs";
import * as StellarSdk from "@stellar/stellar-sdk";

const RPC = "https://soroban-testnet.stellar.org";
const FRIENDBOT = "https://friendbot.stellar.org";
const server = new StellarSdk.rpc.Server(RPC);

async function fundedKeypair() {
  const kp = StellarSdk.Keypair.random();
  const res = await fetch(`${FRIENDBOT}/?addr=${kp.publicKey()}`);
  if (!res.ok) throw new Error(`friendbot failed: HTTP ${res.status}`);
  return kp;
}

async function submit(kp, operation) {
  const account = await server.getAccount(kp.publicKey());
  let tx = new StellarSdk.TransactionBuilder(account, {
    fee: "1000000",
    networkPassphrase: StellarSdk.Networks.TESTNET,
  })
    .addOperation(operation)
    .setTimeout(120)
    .build();
  tx = await server.prepareTransaction(tx);
  tx.sign(kp);
  const sent = await server.sendTransaction(tx);
  if (sent.status === "ERROR") throw new Error(`send failed: ${JSON.stringify(sent.errorResult)}`);
  let got = await server.getTransaction(sent.hash);
  while (got.status === "NOT_FOUND") {
    await new Promise((r) => setTimeout(r, 2000));
    got = await server.getTransaction(sent.hash);
  }
  if (got.status !== "SUCCESS") throw new Error(`tx ${sent.hash} status ${got.status}`);
  return { hash: sent.hash, returnValue: got.returnValue };
}

export async function deployRegistry(wasmPath) {
  const kp = await fundedKeypair();
  const wasm = readFileSync(wasmPath);
  const upload = await submit(
    kp,
    StellarSdk.Operation.uploadContractWasm({ wasm }),
  );
  const wasmHash = StellarSdk.scValToNative(upload.returnValue);
  const create = await submit(
    kp,
    StellarSdk.Operation.createCustomContract({
      address: new StellarSdk.Address(kp.publicKey()),
      wasmHash,
      salt: StellarSdk.hash(Buffer.from(`sentinel-registry-${Date.now()}`)),
    }),
  );
  const contractId = StellarSdk.scValToNative(create.returnValue);
  return { contractId, deployer: kp.publicKey(), uploadTx: upload.hash, createTx: create.hash };
}

export async function attestOnRegistry(contractId, hashHex, score, grade, subject) {
  const kp = await fundedKeypair();
  const contract = new StellarSdk.Contract(contractId);
  const out = await submit(
    kp,
    contract.call(
      "attest",
      new StellarSdk.Address(kp.publicKey()).toScVal(),
      StellarSdk.nativeToScVal(Buffer.from(hashHex, "hex"), { type: "bytes" }),
      StellarSdk.nativeToScVal(score, { type: "u32" }),
      StellarSdk.nativeToScVal(grade, { type: "string" }),
      StellarSdk.nativeToScVal(subject, { type: "string" }),
    ),
  );
  return { id: StellarSdk.scValToNative(out.returnValue)?.toString(), txHash: out.hash, attester: kp.publicKey() };
}

async function simulate(contractId, method, ...args) {
  const kp = StellarSdk.Keypair.random();
  const account = new StellarSdk.Account(kp.publicKey(), "0");
  const tx = new StellarSdk.TransactionBuilder(account, {
    fee: "100",
    networkPassphrase: StellarSdk.Networks.TESTNET,
  })
    .addOperation(new StellarSdk.Contract(contractId).call(method, ...args))
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (!StellarSdk.rpc.Api.isSimulationSuccess(sim)) {
    throw new Error(`simulation failed: ${JSON.stringify(sim.error ?? sim)}`);
  }
  return StellarSdk.scValToNative(sim.result.retval);
}

export const verifyOnRegistry = (contractId, hashHex, score) =>
  simulate(
    contractId,
    "verify",
    StellarSdk.nativeToScVal(Buffer.from(hashHex, "hex"), { type: "bytes" }),
    StellarSdk.nativeToScVal(score, { type: "u32" }),
  );

export const recentOnRegistry = (contractId, limit = 10) =>
  simulate(contractId, "recent", StellarSdk.nativeToScVal(limit, { type: "u32" }));

if (import.meta.url === `file://${process.argv[1]}`) {
  const [cmd, ...a] = process.argv.slice(2);
  const json = (v) => console.log(JSON.stringify(v, (_, x) => (typeof x === "bigint" ? x.toString() : Buffer.isBuffer(x) ? x.toString("hex") : x), 2));
  if (cmd === "deploy") json(await deployRegistry(a[0]));
  else if (cmd === "attest") json(await attestOnRegistry(a[0], a[1], Number(a[2]), a[3], a[4]));
  else if (cmd === "verify") json({ verified: await verifyOnRegistry(a[0], a[1], Number(a[2])) });
  else if (cmd === "recent") json(await recentOnRegistry(a[0], Number(a[1] ?? 10)));
  else { console.error("deploy|attest|verify|recent"); process.exit(2); }
}
