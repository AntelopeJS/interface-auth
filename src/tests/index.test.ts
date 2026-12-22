import { expect } from "chai";
import { HTTPResult } from "@antelopejs/interface-api";
import { SignRaw, ValidateRaw } from "..";

interface TestUser {
  id: string;
  name: string;
  email: string;
  password: string;
}

interface TestUsers {
  default: Omit<TestUser, "id">;
  alternate: Omit<TestUser, "id">;
}

const testUsers: TestUsers = {
  default: {
    name: "Bob",
    email: "bob@email.com",
    password: "very-secure-qwerty123",
  },
  alternate: {
    name: "Alice",
    email: "alice@email.com",
    password: "very-secure-qwerty123",
  },
};

const SUPPLIED_TOKEN = process.env.ANTELOPE_AUTH_TEST_TOKEN;
const ALTERED_LENGTH = 8;

/** Where the suite gets the tokens it asks the provider to verify. */
interface TokenSource {
  valid: () => Promise<string>;
  expired: () => Promise<string>;
  /** The claims of the valid token, as a JSON object. */
  claims: () => string;
}

const signedTokens: TokenSource = {
  valid: () => SignRaw(testUsers.default, { expiresIn: "1h" }),
  expired: async () => {
    const token = await SignRaw(testUsers.default, { expiresIn: "1ms" });
    await new Promise((resolve) => setTimeout(resolve, 10));
    return token;
  },
  claims: () => JSON.stringify(testUsers.default),
};

function suppliedTokens(token: string): TokenSource {
  const {
    ANTELOPE_AUTH_TEST_TOKEN_EXPIRED: expired,
    ANTELOPE_AUTH_TEST_CLAIMS: claims,
  } = process.env;
  if (!expired || !claims) {
    throw new Error(
      "ANTELOPE_AUTH_TEST_TOKEN also needs ANTELOPE_AUTH_TEST_TOKEN_EXPIRED and ANTELOPE_AUTH_TEST_CLAIMS",
    );
  }
  return {
    valid: async () => token,
    expired: async () => expired,
    claims: () => claims,
  };
}

/** Changes the end of a token, where signed formats carry the signature. */
function alterSignature(token: string): string {
  const end = token.slice(-ALTERED_LENGTH);
  const altered = end.replace(/./g, (char) => (char === "A" ? "B" : "A"));
  return token.slice(0, -ALTERED_LENGTH) + altered;
}

async function expectRefused(token: string, kind: string): Promise<void> {
  const outcome: unknown = await ValidateRaw(token).catch(
    (error: unknown) => error,
  );
  expect(outcome, `ValidateRaw of ${kind} token`).to.be.instanceOf(HTTPResult);
}

const tokens = SUPPLIED_TOKEN ? suppliedTokens(SUPPLIED_TOKEN) : signedTokens;

describe("JWT Authentication Tests", () => {
  it("jwt token is valid", async () => {
    const claims: unknown = JSON.parse(tokens.claims());

    const verifiedData = await ValidateRaw(await tokens.valid());

    expect(claims).to.be.an("object").and.not.deep.equal({});
    expect(verifiedData).to.be.an("object");
    expect(verifiedData).to.deep.include(claims);
  });

  it("jwt token is invalid", async () => {
    await expectRefused("invalid.jwt.token", "an invalid");
  });

  it("jwt token is expired", async () => {
    await expectRefused(await tokens.expired(), "an expired");
  });
});

if (SUPPLIED_TOKEN) {
  describe("Provider that refuses to sign", () => {
    it("refuses a token whose signature was altered", async () => {
      await expectRefused(alterSignature(SUPPLIED_TOKEN), "a tampered");
    });

    it("refuses the expired token only for its expiration", async () => {
      const verifiedData = await ValidateRaw(await tokens.expired(), {
        ignoreExpiration: true,
      });

      expect(verifiedData).to.be.an("object");
    });

    it("rejects SignRaw", async () => {
      const outcome = await SignRaw(testUsers.default).then(
        () => "signed",
        () => "refused",
      );

      expect(outcome).to.equal("refused");
    });
  });
}
