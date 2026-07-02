import { zValidator } from "@hono/zod-validator";
import {
  CoordinatorInnerModule,
  createUserSignMessageWithPublicOutput,
  getNetworkConfig,
  IkaClient,
} from "@ika.xyz/sdk";
import { SuiGrpcClient } from "@mysten/sui/grpc";
import { Ed25519Keypair } from "@mysten/sui/keypairs/ed25519";
import { fromHex, toBase64 } from "@mysten/sui/utils";
import { Hono } from "hono";
import { logger } from "hono/logger";
import { z } from "zod";

import { Signer } from "@tentaclepay/sdk";

import type { Curve, HashScheme, SignatureAlgorithm } from "./lib/crypto";
import {
  TENTACLEPAY_EVM_DWALLET_ADDRESS,
  TENTACLEPAY_EVM_SIGNER_ID,
  TENTACLEPAY_PROTOCOL_ID,
} from "./constants";
import { buildPayAndSignAttestationBytes } from "./lib/attestation";
import {
  parseIkaCurve,
  parseIkaHashScheme,
  parseIkaSignatureAlgorithm,
} from "./lib/crypto";
import { buildTypedData, ikaSignatureToEvmSignature } from "./lib/evm";

const suiClient = new SuiGrpcClient({
  network: "testnet",
  baseUrl: "https://fullnode.testnet.sui.io:443",
});
const ikaClient = new IkaClient({
  suiClient,
  config: getNetworkConfig("testnet"),
  cache: true,
});

await ikaClient.initialize();

const app = new Hono();

app.use(logger());

app.get("/", (c) => {
  return c.text("Tentacle Pay Verifier!");
});

const addressQuerySchema = z.object({
  network: z.literal("evm"),
});

app.get("/address", zValidator("query", addressQuerySchema), (c) => {
  return c.json(
    {
      address: TENTACLEPAY_EVM_DWALLET_ADDRESS,
    },
    200
  );
});

const typedDataSchema = z.object({
  domain: z
    .looseObject({
      chainId: z.union([z.string(), z.number()]).optional(),
    })
    .optional(),
  types: z.record(
    z.string(),
    z.array(z.object({ name: z.string(), type: z.string() }))
  ),
  primaryType: z.string(),
  message: z.object({
    from: z.templateLiteral(["0x", z.string()]),
    to: z.templateLiteral(["0x", z.string()]),
    value: z.coerce.bigint(),
    validAfter: z.coerce.bigint(),
    validBefore: z.coerce.bigint(),
    nonce: z.templateLiteral(["0x", z.string()]),
  }),
});

const verifySchema = z.object({
  network: z.literal("evm"),
  type: z.literal("eip3009__signWithAuthorization"),
  data: typedDataSchema,
});

app.post("/verify", zValidator("json", verifySchema), async (c) => {
  const { data } = c.req.valid("json");

  const authorization = data.message;

  const { chainId, ...domainRest } = data.domain ?? {};
  const domain = {
    ...domainRest,
    ...(chainId !== undefined ? { chainId: BigInt(chainId) } : {}),
  };

  const message = fromHex(
    buildTypedData({
      domain,
      types: data.types,
      primaryType: data.primaryType,
      message: authorization,
    })
  );

  await ikaClient.ensureInitialized();
  const ikaCoordinator = ikaClient.ikaConfig.objects.ikaDWalletCoordinator;

  const { object: signerObject } = await suiClient.core.getObject({
    objectId: TENTACLEPAY_EVM_SIGNER_ID,
    include: {
      content: true,
    },
  });

  const signer = Signer.parse(signerObject.content);

  const dwallet = await ikaClient.getDWalletInParticularState(
    signer.dwallet_cap.dwallet_id,
    "Active"
  );
  if (!dwallet.public_user_secret_key_share)
    return c.json({ error: "Invalid shared dWallet" }, 500);

  const publicParameters = await ikaClient.getProtocolPublicParameters(dwallet);

  const [presign] = signer.presigns;
  if (!presign) return c.json({ error: "No presigns available" }, 500);

  const completedPresign = await ikaClient.getPresignInParticularState(
    presign.presign_id,
    "Completed"
  );

  const curve = signer.curve as Curve;
  const signatureAlgorithm = signer.signature_algorithm as SignatureAlgorithm<
    typeof curve
  >;
  const hashScheme = signer.hash_scheme as HashScheme<
    typeof curve,
    typeof signatureAlgorithm
  >;

  const ikaCurve = parseIkaCurve(curve);
  const ikaSignatureAlgorithm = parseIkaSignatureAlgorithm(
    curve,
    signatureAlgorithm
  );
  const ikaHashScheme = parseIkaHashScheme(
    curve,
    signatureAlgorithm,
    hashScheme
  );

  const messageCentralizedSignature =
    await createUserSignMessageWithPublicOutput(
      publicParameters,
      Uint8Array.from(dwallet.state.Active.public_output),
      Uint8Array.from(dwallet.public_user_secret_key_share), // shared dWallet → public share
      Uint8Array.from(completedPresign.state.Completed.presign),
      message, // the PREIMAGE
      ikaHashScheme,
      ikaSignatureAlgorithm,
      ikaCurve
    );

  const validBefore = Number(authorization.validBefore) * 1000;

  const attestationBytes = buildPayAndSignAttestationBytes({
    protocolId: TENTACLEPAY_PROTOCOL_ID,
    signerId: TENTACLEPAY_EVM_SIGNER_ID,
    coordinatorId: ikaCoordinator.objectID,
    amount: authorization.value,
    message,
    messageCentralizedSignature,
    validBefore: BigInt(validBefore),
  });

  const verifierPrivateKey = Bun.env.VERIFIER_PRIVATE_KEY;
  if (!verifierPrivateKey)
    return c.json({ error: "Verifier key not configured" }, 500);

  const keypair = Ed25519Keypair.fromSecretKey(verifierPrivateKey);

  const attestationSignature = await keypair.sign(attestationBytes);

  return c.json(
    {
      protocolId: TENTACLEPAY_PROTOCOL_ID,
      signerId: TENTACLEPAY_EVM_SIGNER_ID,
      coordinatorId: ikaCoordinator.objectID,
      message: toBase64(message),
      messageCentralizedSignature: toBase64(messageCentralizedSignature),
      attestationSignature: attestationSignature.toBase64(),
      validBefore,
    },
    200
  );
});

const signatureQuerySchema = z.object({
  sign_id: z.templateLiteral(["0x", z.string()]),
  network: z.literal("evm"),
});

app.get("/signature", zValidator("query", signatureQuerySchema), async (c) => {
  const { sign_id } = c.req.valid("query");

  const { object: signObject } = await suiClient.core
    .getObject({
      objectId: sign_id,
      include: {
        content: true,
      },
    })
    .catch(() => ({ object: null }));
  if (!signObject) return c.json({ error: "Sign not found" }, 404);

  const sign = CoordinatorInnerModule.SignSession.parse(signObject.content);

  if (sign.state.$kind !== "Completed" || !sign.state.Completed?.signature)
    return c.json({ error: "Signature not completed" }, 400);

  const signature = ikaSignatureToEvmSignature(sign.state.Completed.signature);

  return c.json(
    {
      signature,
    },
    200
  );
});

export default {
  fetch: app.fetch,
  port: 3001,
};
