import type {
  HashTypedDataParameters,
  HashTypedDataReturnType,
  Hex,
  TypedData,
} from "viem";
import {
  concat,
  getTypesForEIP712Domain,
  hashDomain,
  hashStruct,
  toHex,
  validateTypedData,
} from "viem";

export function ikaSignatureToEvmSignature(signature: number[] | Uint8Array) {
  const bytes =
    signature instanceof Uint8Array ? signature : Uint8Array.from(signature);
  const [recoveryId] = bytes;

  const r = toHex(bytes.slice(1, 33));
  const s = toHex(bytes.slice(33, 65));
  const v = (recoveryId ?? 0) + 27;

  return concat([r, s, toHex(v, { size: 1 })]);
}

type MessageTypeProperty = {
  name: string;
  type: string;
};

export function buildTypedData<
  const typedData extends TypedData | Record<string, unknown>,
  primaryType extends keyof typedData | "EIP712Domain",
>(
  parameters: HashTypedDataParameters<typedData, primaryType>
): HashTypedDataReturnType {
  const {
    domain = {},
    message,
    primaryType,
  } = parameters as HashTypedDataParameters;
  const types = {
    EIP712Domain: getTypesForEIP712Domain({ domain }),
    ...parameters.types,
  };

  // Need to do a runtime validation check on addresses, byte ranges, integer ranges, etc
  // as we can't statically check this with TypeScript.
  validateTypedData({
    domain,
    message,
    primaryType,
    types,
  });

  const parts: Hex[] = ["0x1901"];
  if (domain)
    parts.push(
      hashDomain({
        domain,
        types: types as Record<string, MessageTypeProperty[]>,
      })
    );

  if (primaryType !== "EIP712Domain")
    parts.push(
      hashStruct({
        data: message,
        primaryType,
        types: types as Record<string, MessageTypeProperty[]>,
      })
    );

  return concat(parts);
}
