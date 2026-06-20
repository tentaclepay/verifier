import { zValidator } from "@hono/zod-validator";
import { Hono } from "hono";
import { z } from "zod";
import { Env } from "./env";
import { buildPayAndSignAttestationBytes } from "@tentaclepay/sdk";
import { Ed25519Keypair } from "@mysten/sui/keypairs/ed25519";

const app = new Hono<Env>();

app.get("/", (c) => {
	return c.text("Tentacle Pay verifier!");
});

const verifySchema = z.object({
	protocolId: z.string(),
	signerId: z.string(),
	coordinatorId: z.string(),
	amount: z.string(),
	message: z.base64(),
	messageCentralizedSignature: z.base64(),
	validBefore: z.number(),
});

app.post("/verify", zValidator("json", verifySchema), async (c) => {
	const {
		protocolId,
		signerId,
		coordinatorId,
		amount,
		message,
		messageCentralizedSignature,
		validBefore,
	} = c.req.valid("json");

	const attestationBytes = buildPayAndSignAttestationBytes({
		protocolId,
		signerId,
		coordinatorId,
		amount: BigInt(amount),
		message: Uint8Array.fromBase64(message),
		messageCentralizedSignature: Uint8Array.fromBase64(
			messageCentralizedSignature,
		),
		validBefore: BigInt(validBefore),
	});

	const keypair = Ed25519Keypair.fromSecretKey(c.env.VERIFIER_PRIVATE_KEY);

	const attestationSignature = await keypair.sign(attestationBytes);

	return c.json(
		{
			attestationSignature: attestationSignature.toBase64(),
		},
		200,
	);
});

export default app;
