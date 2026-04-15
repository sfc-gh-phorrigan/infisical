import crypto from "node:crypto";

import handlebars from "handlebars";
import { customAlphabet } from "nanoid";
import snowflake from "snowflake-sdk";
import { z } from "zod";

import { TDynamicSecrets } from "@app/db/schemas";
import { BadRequestError } from "@app/lib/errors";
import { sanitizeString } from "@app/lib/fn";
import { validateHandlebarTemplate } from "@app/lib/template/validate-handlebars";

import { ActorIdentityAttributes } from "../../dynamic-secret-lease/dynamic-secret-lease-types";
import { DynamicSecretSnowflakeKeyPairSchema, TDynamicProviderFns } from "./models";
import { generateUsername } from "./templateUtils";

// destroy client requires callback
const noop = () => {};

const nanoid = customAlphabet("abcdefghijklmnopqrstuvwxyz0123456789", 12);

const getDaysToExpiry = (expiryDate: Date) => {
  const start = new Date().getTime();
  const end = new Date(expiryDate).getTime();
  const diffTime = Math.abs(end - start);
  return Math.ceil(diffTime / (1000 * 60 * 60 * 24));
};

/**
 * Generates a 2048-bit RSA key pair and returns:
 *  - privateKeyPem: PKCS#8 PEM (what the caller uses to authenticate)
 *  - publicKeyBody: base64 string with header/footer stripped (what Snowflake stores)
 */
const generateRsaKeyPair = (): { privateKeyPem: string; publicKeyBody: string } => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" }
  });

  // Snowflake requires the public key without PEM headers/footers and without newlines
  const publicKeyBody = publicKey
    .replace("-----BEGIN PUBLIC KEY-----", "")
    .replace("-----END PUBLIC KEY-----", "")
    .replace(/\n/g, "")
    .trim();

  return { privateKeyPem: privateKey, publicKeyBody };
};

const getSnowflakeClient = async (providerInputs: z.infer<typeof DynamicSecretSnowflakeKeyPairSchema>) => {
  const connectionConfig: snowflake.ConnectionOptions = {
    account: `${providerInputs.orgId}-${providerInputs.accountId}`,
    username: providerInputs.username,
    application: "Infisical"
  };

  if (providerInputs.authType === "keypair") {
    connectionConfig.authenticator = "SNOWFLAKE_JWT";
    connectionConfig.privateKey = providerInputs.privateKey;
  } else {
    // password fallback (for connection validation with existing accounts)
    connectionConfig.password = providerInputs.password;
  }

  const client = snowflake.createConnection(connectionConfig);
  await client.connectAsync(noop);
  return client;
};

export const SnowflakeKeyPairProvider = (): TDynamicProviderFns => {
  const validateProviderInputs = async (inputs: unknown) => {
    const providerInputs = await DynamicSecretSnowflakeKeyPairSchema.parseAsync(inputs);

    validateHandlebarTemplate("Snowflake KeyPair creation", providerInputs.creationStatement, {
      allowedExpressions: (val) => ["username", "public_key", "expiration"].includes(val)
    });
    if (providerInputs.renewStatement) {
      validateHandlebarTemplate("Snowflake KeyPair renew", providerInputs.renewStatement, {
        allowedExpressions: (val) => ["username", "expiration"].includes(val)
      });
    }
    validateHandlebarTemplate("Snowflake KeyPair revoke", providerInputs.revocationStatement, {
      allowedExpressions: (val) => ["username"].includes(val)
    });

    return providerInputs;
  };

  const validateConnection = async (inputs: unknown) => {
    const providerInputs = await validateProviderInputs(inputs);
    let client;
    try {
      client = await getSnowflakeClient(providerInputs);
      const isValid = await Promise.race([
        client.isValidAsync(),
        new Promise((_, reject) => {
          setTimeout(() => reject(new BadRequestError({ message: "Connection timeout - verify credentials" })), 10000);
        })
      ]);
      return isValid as boolean;
    } catch (err) {
      const sensitiveTokens = [
        providerInputs.authType === "keypair" ? providerInputs.privateKey : providerInputs.password,
        providerInputs.username,
        providerInputs.accountId,
        providerInputs.orgId
      ].filter(Boolean) as string[];

      const sanitizedMessage = sanitizeString({
        unsanitizedString: (err as Error)?.message,
        tokens: sensitiveTokens
      });
      throw new BadRequestError({ message: `Failed to connect: ${sanitizedMessage}` });
    } finally {
      if (client) client.destroy(noop);
    }
  };

  const create = async (data: {
    inputs: unknown;
    expireAt: number;
    usernameTemplate?: string | null;
    identity: ActorIdentityAttributes;
    dynamicSecret: TDynamicSecrets;
  }) => {
    const { inputs, expireAt, usernameTemplate, identity, dynamicSecret } = data;
    const providerInputs = await validateProviderInputs(inputs);

    const username = await generateUsername(usernameTemplate, {
      decryptedDynamicSecretInputs: inputs,
      dynamicSecret,
      identity,
      usernamePrefix: "infisical_"
    });

    const { privateKeyPem, publicKeyBody } = generateRsaKeyPair();
    const expiration = getDaysToExpiry(new Date(expireAt));

    const client = await getSnowflakeClient(providerInputs);

    try {
      const creationStatement = handlebars.compile(providerInputs.creationStatement, { noEscape: true })({
        username,
        public_key: publicKeyBody,
        expiration
      });

      // Track whether CREATE USER succeeded so we can compensate on failure.
      // Snowflake DDL (CREATE USER) does not roll back when a subsequent
      // statement in the same transaction fails, so we must explicitly drop
      // the user if anything after creation goes wrong.
      let userCreated = false;
      const statements = creationStatement
        .split(";")
        .map((s) => s.trim())
        .filter(Boolean);

      for (const sql of statements) {
        // eslint-disable-next-line no-await-in-loop
        await new Promise<void>((resolve, reject) => {
          client.execute({
            sqlText: sql,
            complete(err) {
              if (err) return reject(err);
              return resolve();
            }
          });
        }).catch(async (err) => {
          if (userCreated) {
            // Best-effort compensating DROP USER to avoid orphaned users
            await new Promise<void>((res) => {
              client.execute({
                sqlText: `DROP USER IF EXISTS "${username}"`,
                complete() {
                  res();
                }
              });
            });
          }
          throw err;
        });

        if (!userCreated && sql.toUpperCase().trimStart().startsWith("CREATE USER")) {
          userCreated = true;
        }
      }
    } catch (err) {
      const sanitizedMessage = sanitizeString({
        unsanitizedString: (err as Error).message,
        tokens: [username, publicKeyBody, providerInputs.username]
      });
      throw new BadRequestError({ message: `Failed to create lease: ${sanitizedMessage}` });
    } finally {
      client.destroy(noop);
    }

    return {
      entityId: username,
      data: {
        DB_USERNAME: username,
        RSA_PRIVATE_KEY: privateKeyPem
      }
    };
  };

  const revoke = async (inputs: unknown, username: string) => {
    const providerInputs = await validateProviderInputs(inputs);
    const client = await getSnowflakeClient(providerInputs);

    try {
      const revokeStatement = handlebars.compile(providerInputs.revocationStatement)({ username });
      const statements = revokeStatement
        .split(";")
        .map((s) => s.trim())
        .filter(Boolean);

      for (const sql of statements) {
        // eslint-disable-next-line no-await-in-loop
        await new Promise<void>((resolve, reject) => {
          client.execute({
            sqlText: sql,
            complete(err) {
              if (err) return reject(err);
              return resolve();
            }
          });
        });
      }
    } catch (err) {
      const sanitizedMessage = sanitizeString({
        unsanitizedString: (err as Error).message,
        tokens: [username, providerInputs.username]
      });
      throw new BadRequestError({ message: `Failed to revoke lease: ${sanitizedMessage}` });
    } finally {
      client.destroy(noop);
    }

    return { entityId: username };
  };

  const renew = async (inputs: unknown, entityId: string, expireAt: number) => {
    const providerInputs = await validateProviderInputs(inputs);
    if (!providerInputs.renewStatement) return { entityId };

    const client = await getSnowflakeClient(providerInputs);

    try {
      const expiration = getDaysToExpiry(new Date(expireAt));
      const renewStatement = handlebars.compile(providerInputs.renewStatement)({
        username: entityId,
        expiration
      });

      const statements = renewStatement
        .split(";")
        .map((s) => s.trim())
        .filter(Boolean);

      for (const sql of statements) {
        // eslint-disable-next-line no-await-in-loop
        await new Promise<void>((resolve, reject) => {
          client.execute({
            sqlText: sql,
            complete(err) {
              if (err) return reject(err);
              return resolve();
            }
          });
        });
      }
    } catch (err) {
      const sanitizedMessage = sanitizeString({
        unsanitizedString: (err as Error).message,
        tokens: [entityId, providerInputs.username]
      });
      throw new BadRequestError({ message: `Failed to renew lease: ${sanitizedMessage}` });
    } finally {
      client.destroy(noop);
    }

    return { entityId };
  };

  return {
    validateProviderInputs,
    validateConnection,
    create,
    revoke,
    renew
  };
};
