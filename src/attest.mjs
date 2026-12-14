// On-chain audit attestation: anchor a Soroban Sentinel report hash on
// Stellar testnet so anyone can verify *which* report was produced and
// *when*, without trusting the auditor's word. Testnet only, friendbot
// funded throwaway account — no real funds, no user wallet involved.
import * as StellarSdk from "@stellar/stellar-sdk";

const HORIZON = "https://horizon-testnet.stellar.org";
const FRIENDBOT = "https://friendbot.stellar.org";

export async function attestReportHash(hashHex, { score, grade }) {
  const server = new StellarSdk.Horizon.Server(HORIZON);
  const kp = StellarSdk.Keypair.random();
  const fundRes = await fetch(`${FRIENDBOT}/?addr=${kp.publicKey()}`);
  if (!fundRes.ok) throw new Error(`friendbot failed: HTTP ${fundRes.status}`);
  const account = await server.loadAccount(kp.publicKey());
  // manageData value is capped at 64 bytes: store first 32 bytes of the
  // SHA-256 (hex) — collision-resistant enough to bind the full report,
  // whose full hash lives in the report itself.
  const tx = new StellarSdk.TransactionBuilder(account, {
    fee: StellarSdk.BASE_FEE,
    networkPassphrase: StellarSdk.Networks.TESTNET,
  })
    .addOperation(
      StellarSdk.Operation.manageData({
        name: "sentinel:report",
        value: hashHex.slice(0, 64),
      }),
    )
    .addOperation(
      StellarSdk.Operation.manageData({
        name: "sentinel:score",
        value: `${score}/100 grade ${grade}`,
      }),
    )
    .setTimeout(120)
    .build();
  tx.sign(kp);
  const res = await server.submitTransaction(tx);
  return {
    account: kp.publicKey(),
    txHash: res.hash,
    explorer: `https://stellar.expert/explorer/testnet/tx/${res.hash}`,
  };
}
